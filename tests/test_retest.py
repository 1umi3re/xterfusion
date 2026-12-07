"""Unit tests for post-remediation finding retests (``xterfusion.retest``)."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import types
import unittest

from xterfusion.graphs import ExplorationGraph
from xterfusion.models import (
    EvidenceMeta,
    EvidenceStrength,
    ExplorationNodeType,
    NodeStatus,
    ScopePolicy,
    ValidationError,
    VerificationOutcome,
    utc_now_iso,
)
from xterfusion.retest import (
    ACTIVE_RETEST_STATUSES,
    RETEST_COLUMNS,
    RETEST_STATUSES,
    RETEST_VERDICTS,
    TERMINAL_RETEST_STATUSES,
    RetestService,
    ensure_retest_schema,
)
from xterfusion.storage import EvidenceStore, StateStore


class StubVerifier:
    """Scriptable IndependentVerifier stand-in (no tools, no network)."""

    def __init__(self) -> None:
        self.finding_outcome: object = None
        self.patch_outcome: object = None
        self.raise_error: BaseException | None = None
        self.finding_calls: list[str] = []
        self.patch_calls: list[dict[str, object]] = []

    def verify_finding(self, finding_id: str) -> object:
        self.finding_calls.append(finding_id)
        if self.raise_error is not None:
            raise self.raise_error
        return self.finding_outcome

    def verify_patch(
        self,
        finding_id: str,
        patch_probe: dict[str, object] | None = None,
        functional_probe: dict[str, object] | None = None,
    ) -> object:
        self.patch_calls.append(
            {
                "finding_id": finding_id,
                "patch_probe": patch_probe,
                "functional_probe": functional_probe,
            }
        )
        if self.raise_error is not None:
            raise self.raise_error
        return self.patch_outcome


class TestFindingRetests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.evidence = EvidenceStore(self.store, self.root / "evidence")
        self.exp = ExplorationGraph(self.store)
        self.task_id = "task_retest_01"
        self.scope = ScopePolicy(allowed_domains=["corp.local"], allowed_ports=[443])
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO tasks (task_id, name, raw_goal, scope_json, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self.task_id,
                    "Retest Task",
                    "Retest corp.local",
                    json.dumps(self.scope.to_dict()),
                    "running",
                    utc_now_iso(),
                    utc_now_iso(),
                ),
            )
        self.evidence_hash = self.evidence.put_text(
            self.task_id, "HTTP/1.1 200 OK\nSQL error near '1''", source="http_probe"
        )
        self.finding = self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.FINDING,
            title="SQL injection on /login",
            summary="Error-based SQLi in the username parameter",
            created_by="worker_1",
            evidence=EvidenceMeta(
                source="http_probe",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.92,
                invalidation_conditions="Endpoint patched or WAF blocks payload",
                evidence_hashes=[self.evidence_hash],
            ),
            payload={
                "severity": "high",
                "confidence": 0.92,
                "url": "https://corp.local/login",
                "verification": {"verdict": "insufficient_evidence", "reason": "needs re-probe"},
            },
        )
        self.verifier = StubVerifier()
        self.service = RetestService(self.store, self.verifier, self.exp)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    # -- helpers -----------------------------------------------------------
    def _add_finding(self, title: str, payload: dict[str, object] | None = None) -> str:
        node = self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.FINDING,
            title=title,
            summary=f"summary for {title}",
            created_by="worker_1",
            evidence=EvidenceMeta(
                source="http_probe",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.8,
                invalidation_conditions="Target patched",
                evidence_hashes=[self.evidence_hash],
            ),
            payload=payload or {"severity": "medium", "confidence": 0.8},
        )
        return node.node_id

    def _verification_outcome(self, verdict: NodeStatus, reason: str = "verifier reason") -> VerificationOutcome:
        return VerificationOutcome(
            finding_id=self.finding.node_id,
            verdict=verdict,
            reason=reason,
            verifier_session_id="verifier_test_session",
            evidence_hashes=[self.evidence_hash],
        )

    def _run_one(self, finding_id: str = "") -> dict:
        row = self.service.create(finding_id or self.finding.node_id)
        return self.service.run(row["retest_id"])

    # -- schema ------------------------------------------------------------
    def test_schema_is_idempotent_and_matches_declared_columns(self) -> None:
        ensure_retest_schema(self.store)
        ensure_retest_schema(self.store)
        RetestService(self.store, self.verifier, self.exp).ensure_schema()

        columns = tuple(
            row["name"] for row in self.store.fetchall("PRAGMA table_info(finding_retests)")
        )
        self.assertEqual(columns, RETEST_COLUMNS)

        indexes = self.store.fetchall(
            "SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'finding_retests'"
        )
        active_index = next(
            (row["sql"] or "" for row in indexes if "idx_finding_retests_active" in row["name"]),
            "",
        )
        self.assertIn("UNIQUE", active_index.upper())
        self.assertIn("pending", active_index)
        self.assertIn("running", active_index)

        self.assertEqual(
            RETEST_STATUSES, ("pending", "running", "completed", "failed", "stopped")
        )
        self.assertEqual(ACTIVE_RETEST_STATUSES, ("pending", "running"))
        self.assertEqual(TERMINAL_RETEST_STATUSES, ("completed", "failed", "stopped"))
        self.assertEqual(RETEST_VERDICTS, ("reproduced", "fixed", "inconclusive"))

    # -- create ------------------------------------------------------------
    def test_create_snapshots_finding_and_note(self) -> None:
        row = self.service.create(
            self.finding.node_id, requested_by="analyst_7", note="retest after WAF rollout"
        )
        self.assertEqual(row["finding_id"], self.finding.node_id)
        self.assertEqual(row["task_id"], self.task_id)
        self.assertEqual(row["requested_by"], "analyst_7")
        self.assertEqual(row["status"], "pending")
        self.assertEqual(row["verdict"], "")
        self.assertEqual(row["note"], "retest after WAF rollout")
        self.assertEqual(row["conversation_id"], "")
        self.assertEqual(row["started_at"], "")
        self.assertEqual(row["finished_at"], "")
        self.assertTrue(row["created_at"])

        snapshot = row["snapshot"]
        self.assertEqual(snapshot["finding_id"], self.finding.node_id)
        self.assertEqual(snapshot["task_id"], self.task_id)
        self.assertEqual(snapshot["title"], self.finding.title)
        self.assertEqual(snapshot["summary"], self.finding.summary)
        self.assertEqual(snapshot["status"], NodeStatus.CANDIDATE.value)
        self.assertEqual(snapshot["payload"]["severity"], "high")
        self.assertEqual(snapshot["evidence_hashes"], [self.evidence_hash])
        self.assertEqual(snapshot["verifier_verdict"], "insufficient_evidence")
        self.assertEqual(snapshot["evidence"]["strength"], "direct_observation")
        self.assertEqual(snapshot["note"], "retest after WAF rollout")
        json.loads(row["snapshot_json"])  # immutable snapshot must be valid JSON

        # Later graph mutations must not rewrite the snapshot taken at request time.
        self.exp.update_status(
            node_id=self.finding.node_id,
            new_status=NodeStatus.VERIFIED,
            actor="verifier_1",
            extra_payload={"verification": {"verdict": "verified", "reason": "now reproduced"}},
        )
        reloaded = self.service.get(row["retest_id"])
        assert reloaded is not None
        self.assertEqual(reloaded["snapshot"]["status"], NodeStatus.CANDIDATE.value)
        self.assertEqual(reloaded["snapshot"]["verifier_verdict"], "insufficient_evidence")

    def test_create_rejects_missing_and_non_finding_nodes(self) -> None:
        with self.assertRaises(ValueError):
            self.service.create("node_does_not_exist")
        fact = self.exp.add_node(
            task_id=self.task_id,
            node_type=ExplorationNodeType.FACT,
            title="Fact node",
            summary="not a finding",
            created_by="worker_1",
            evidence=EvidenceMeta(
                source="probe",
                strength=EvidenceStrength.DIRECT_OBSERVATION,
                confidence=0.9,
                invalidation_conditions="n/a",
            ),
        )
        with self.assertRaises(ValueError):
            self.service.create(fact.node_id)

    def test_one_active_retest_per_finding_enforced_at_db_and_service_level(self) -> None:
        first = self.service.create(self.finding.node_id)
        with self.assertRaises(ValueError):
            self.service.create(self.finding.node_id)
        self.assertEqual(len(self.service.list(finding_id=self.finding.node_id)), 1)

        # Database-level partial unique index also blocks a directly inserted running row.
        with self.assertRaises(sqlite3.IntegrityError):
            with self.store.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO finding_retests
                    (retest_id, finding_id, task_id, requested_by, status, verdict,
                     snapshot_json, result_json, conversation_id, created_at,
                     started_at, finished_at)
                    VALUES ('rts_manual', ?, ?, 'operator', 'running', '', '{}', '{}', '', ?, '', '')
                    """,
                    (self.finding.node_id, self.task_id, utc_now_iso()),
                )

        # Finishing the active retest releases the uniqueness slot.
        self.verifier.finding_outcome = self._verification_outcome(NodeStatus.VERIFIED)
        self.service.run(first["retest_id"])
        second = self.service.create(self.finding.node_id)
        self.assertNotEqual(first["retest_id"], second["retest_id"])
        self.assertIsNotNone(self.service.active_for_finding(self.finding.node_id))
        self.service.stop(second["retest_id"])
        self.assertIsNone(self.service.active_for_finding(self.finding.node_id))
        third = self.service.create(self.finding.node_id)
        self.assertEqual(third["status"], "pending")

    # -- run: verdict mapping ---------------------------------------------
    def test_run_maps_all_verifier_outcomes(self) -> None:
        cases = (
            (NodeStatus.VERIFIED, "reproduced"),
            (NodeStatus.REJECTED, "fixed"),
            (NodeStatus.DISPROVED, "fixed"),
            (NodeStatus.EXCLUDED, "fixed"),
            (NodeStatus.INSUFFICIENT_EVIDENCE, "inconclusive"),
            (NodeStatus.COMPLETED, "inconclusive"),
        )
        for verifier_verdict, expected in cases:
            with self.subTest(verdict=verifier_verdict.value):
                self.verifier.finding_outcome = self._verification_outcome(
                    verifier_verdict, reason=f"reported {verifier_verdict.value}"
                )
                row = self.service.run(self.service.create(self.finding.node_id)["retest_id"])
                self.assertEqual(row["status"], "completed")
                self.assertEqual(row["verdict"], expected)
                self.assertEqual(row["result"]["verdict"], expected)
                self.assertEqual(row["result"]["mode"], "finding")
                self.assertEqual(row["result"]["verifier_verdict"], verifier_verdict.value)
                self.assertEqual(row["result"]["verifier_session_id"], "verifier_test_session")
                self.assertEqual(row["result"]["evidence_hashes"], [self.evidence_hash])
                self.assertIn(verifier_verdict.value, row["result"]["reason"])
                self.assertTrue(row["started_at"])
                self.assertTrue(row["finished_at"])
                self.assertIsNone(self.service.active_for_finding(self.finding.node_id))

        self.assertEqual(self.verifier.finding_calls.count(self.finding.node_id), len(cases))
        self.assertEqual(self.verifier.patch_calls, [])

    def test_run_accepts_plain_outcome_stub_object(self) -> None:
        self.verifier.finding_outcome = types.SimpleNamespace(
            verdict=NodeStatus.REJECTED,
            reason="no longer reproducible",
            verifier_session_id="verifier_stub",
            evidence_hashes=["deadbeef"],
        )
        row = self._run_one()
        self.assertEqual(row["status"], "completed")
        self.assertEqual(row["verdict"], "fixed")
        self.assertEqual(row["result"]["verifier_session_id"], "verifier_stub")
        self.assertEqual(row["result"]["evidence_hashes"], ["deadbeef"])

    def test_run_converts_verifier_exception_into_failed_retest(self) -> None:
        self.verifier.raise_error = RuntimeError("evidence store unavailable")
        row = self._run_one()
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["verdict"], "inconclusive")
        self.assertEqual(row["result"]["verdict"], "inconclusive")
        self.assertIn("evidence store unavailable", row["result"]["error"])
        self.assertIn("RuntimeError", row["result"]["error"])
        self.assertTrue(row["started_at"])
        self.assertTrue(row["finished_at"])
        self.assertIsNone(self.service.active_for_finding(self.finding.node_id))

        with self.assertRaises(ValueError):
            self.service.run(row["retest_id"])
        with self.assertRaises(ValueError):
            self.service.run("rts_unknown")

    def test_run_requires_pending_status(self) -> None:
        pending = self.service.create(self.finding.node_id)
        self.service.stop(pending["retest_id"])
        with self.assertRaises(ValueError):
            self.service.run(pending["retest_id"])

        self.verifier.finding_outcome = self._verification_outcome(NodeStatus.REJECTED)
        completed = self._run_one()
        with self.assertRaises(ValueError):
            self.service.run(completed["retest_id"])

    # -- run: patch / remediation path ------------------------------------
    def test_remediation_payload_switches_to_verify_patch(self) -> None:
        patch_probe = {
            "tool_name": "http_probe",
            "target": "https://corp.local/login",
            "expected_status": 403,
        }
        functional_probe = {
            "tool_name": "http_probe",
            "target": "https://corp.local/health",
            "expected_substring": "ok",
        }
        finding_id = self._add_finding(
            "SQL injection after patch",
            payload={
                "severity": "high",
                "remediation": {"attempt": 1},
                "patch_probe": patch_probe,
                "functional_probe": functional_probe,
            },
        )
        self.verifier.patch_outcome = {
            "finding_id": finding_id,
            "verdict": "patch_verified",
            "still_vulnerable": False,
            "functional_ok": True,
            "fact_node_id": "fact_patch_1",
            "verifier_session_id": "verifier_patch_1",
            "evidence_hashes": ["patchhash1"],
            "summary": "Patch verified; exploit blocked and service healthy.",
        }
        row = self.service.run(self.service.create(finding_id)["retest_id"])
        self.assertEqual(row["status"], "completed")
        self.assertEqual(row["verdict"], "fixed")
        self.assertEqual(row["result"]["mode"], "patch")
        self.assertEqual(row["result"]["verifier_verdict"], "patch_verified")
        self.assertFalse(row["result"]["still_vulnerable"])
        self.assertTrue(row["result"]["functional_ok"])
        self.assertEqual(row["result"]["evidence_hashes"], ["patchhash1"])
        self.assertEqual(len(self.verifier.patch_calls), 1)
        self.assertEqual(self.verifier.patch_calls[0]["patch_probe"], patch_probe)
        self.assertEqual(self.verifier.patch_calls[0]["functional_probe"], functional_probe)
        self.assertNotIn(finding_id, self.verifier.finding_calls)

        # patch_bypassed -> still reproducible; functional_regression -> inconclusive.
        for patch_verdict, expected in (
            ("patch_bypassed", "reproduced"),
            ("functional_regression", "inconclusive"),
        ):
            with self.subTest(patch_verdict=patch_verdict):
                self.verifier.patch_outcome = {
                    "finding_id": finding_id,
                    "verdict": patch_verdict,
                    "still_vulnerable": patch_verdict == "patch_bypassed",
                    "functional_ok": patch_verdict != "functional_regression",
                    "summary": f"patch result {patch_verdict}",
                }
                row = self.service.run(self.service.create(finding_id)["retest_id"])
                self.assertEqual(row["status"], "completed")
                self.assertEqual(row["verdict"], expected)

    def test_verification_mode_marker_also_switches_to_verify_patch(self) -> None:
        finding_id = self._add_finding(
            "Remediated XSS", payload={"verification_mode": "remediation", "severity": "medium"}
        )
        self.verifier.patch_outcome = {"verdict": "patch_verified", "functional_ok": True}
        row = self.service.run(self.service.create(finding_id)["retest_id"])
        self.assertEqual(row["result"]["mode"], "patch")
        self.assertEqual(row["verdict"], "fixed")
        self.assertEqual(self.verifier.patch_calls[-1]["patch_probe"], None)

    # -- stop / list / get / active ---------------------------------------
    def test_stop_list_get_and_active_filters(self) -> None:
        pending = self.service.create(self.finding.node_id)
        self.assertIsNotNone(self.service.active_for_finding(self.finding.node_id))
        stopped = self.service.stop(pending["retest_id"])
        self.assertEqual(stopped["status"], "stopped")
        self.assertTrue(stopped["finished_at"])
        self.assertIsNone(self.service.active_for_finding(self.finding.node_id))
        # Stopping a terminal retest is a no-op, not an error.
        self.assertEqual(self.service.stop(pending["retest_id"])["status"], "stopped")

        self.verifier.finding_outcome = self._verification_outcome(NodeStatus.REJECTED)
        completed = self._run_one()
        self.assertEqual(self.service.stop(completed["retest_id"])["status"], "completed")

        second_finding = self._add_finding("Second finding")
        self.verifier.finding_outcome = self._verification_outcome(NodeStatus.VERIFIED)
        second = self._run_one(second_finding)

        all_rows = self.service.list()
        self.assertEqual(len(all_rows), 3)
        self.assertEqual(all_rows[0]["retest_id"], second["retest_id"])  # newest first
        self.assertEqual(
            [row["retest_id"] for row in self.service.list(finding_id=self.finding.node_id)],
            [completed["retest_id"], stopped["retest_id"]],
        )
        self.assertEqual(len(self.service.list(status="completed")), 2)
        self.assertEqual(len(self.service.list(status="stopped")), 1)
        self.assertEqual(len(self.service.list(limit=1)), 1)
        self.assertEqual(len(self.service.list(limit=0)), 1)  # clamped to a sane page
        self.assertEqual(self.service.list(finding_id="node_unknown"), [])
        self.assertIsNone(self.service.get("rts_unknown"))
        got = self.service.get(completed["retest_id"])
        assert got is not None
        self.assertEqual(got["verdict"], "fixed")
        with self.assertRaises(ValueError):
            self.service.stop("rts_unknown")

    def test_lifecycle_is_audited(self) -> None:
        self.verifier.finding_outcome = self._verification_outcome(NodeStatus.VERIFIED)
        row = self._run_one()
        self.service.stop(self.service.create(self.finding.node_id)["retest_id"])

        events = self.store.get_audit_events(self.task_id)
        event_types = [event["event_type"] for event in events]
        self.assertIn("finding_retest_created", event_types)
        self.assertIn("finding_retest_started", event_types)
        self.assertIn("finding_retest_completed", event_types)
        self.assertIn("finding_retest_stopped", event_types)
        created_event = next(
            event for event in events if event["event_type"] == "finding_retest_completed"
        )
        self.assertEqual(created_event["payload"]["retest_id"], row["retest_id"])
        self.assertEqual(created_event["payload"]["verdict"], "reproduced")
        self.assertTrue(self.store.verify_audit_chain()["valid"])


if __name__ == "__main__":
    unittest.main()
