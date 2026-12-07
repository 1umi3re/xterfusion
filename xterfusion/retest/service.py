"""Finding retest service: request, execute, and track post-remediation verification.

A *retest* is an operator-requested, independently executed re-check of one
Finding.  It complements (never replaces) the Independent Verifier: the verifier
decides whether a candidate Finding is real, while a retest asks the same
verifier machinery *again* after a remediation attempt to decide whether the
issue is still reproducible.

Verdict semantics (deliberately conservative; see :class:`RetestService`):

* ``reproduced`` - a *completed* retest produced evidence that the issue is
  still reproducible (verifier returned ``VERIFIED`` for the finding, or a
  patch probe reported the vulnerability still present).
* ``fixed`` - a *completed* retest produced evidence that the issue is no longer
  reproducible (verifier returned ``REJECTED``/``DISPROVED``/``EXCLUDED``, or a
  remediation patch probe verified the fix).  ``fixed`` is never emitted for a
  failed, stopped, pending, or running retest.
* ``inconclusive`` - the retest ran but the evidence cannot decide (insufficient
  evidence, unknown verifier verdict), or the verifier raised / crashed.  A row
  with status ``failed`` always carries ``inconclusive`` (or empty) verdict, so
  downstream reporting must key "fixed" off ``status == 'completed'`` as well.

Schema ownership lives in :mod:`xterfusion.retest.schema`.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Mapping
from typing import Any

from xterfusion.models import (
    ExplorationNode,
    ExplorationNodeType,
    ValidationError,
    new_id,
    utc_now_iso,
)
from xterfusion.storage.db import StateStore

from .schema import ensure_retest_schema


#: Every status a ``finding_retests`` row can have.
RETEST_STATUSES: tuple[str, ...] = ("pending", "running", "completed", "failed", "stopped")

#: Statuses that violate the one-active-retest-per-finding guarantee.
ACTIVE_RETEST_STATUSES: tuple[str, ...] = ("pending", "running")

#: Statuses after which a retest can never run or stop again.
TERMINAL_RETEST_STATUSES: tuple[str, ...] = ("completed", "failed", "stopped")

#: Every verdict a completed retest can carry.
RETEST_VERDICTS: tuple[str, ...] = ("reproduced", "fixed", "inconclusive")

#: How many retests ``list()`` may page through at once.
MAX_RETEST_LIMIT = 500
DEFAULT_RETEST_LIMIT = 50

_MAX_TEXT_CHARS = 2000
_MAX_NOTE_CHARS = 2000
_MAX_EVIDENCE_HASHES = 200
_MAX_HASH_CHARS = 128
_MAX_REASON_CHARS = 4000

# Finding payload keys/flags that switch the retest from a plain re-verification
# to the Independent Verifier's patch/remediation path (``verify_patch``).
_PATCH_INDICATORS: tuple[str, ...] = (
    "remediation",
    "patch",
    "patch_probe",
    "functional_probe",
    "remediation_applied",
    "retest_patch",
)
_PATCH_MODES: frozenset[str] = frozenset({"patch", "remediation", "post_patch", "verify_patch"})

_FINDING_REPRODUCED_TOKENS: frozenset[str] = frozenset(
    {"verified", "reproduced", "reproducible", "still_vulnerable", "confirmed", "open"}
)
_FINDING_FIXED_TOKENS: frozenset[str] = frozenset(
    {"rejected", "disproved", "excluded", "fixed", "patched", "not_reproduced", "not_reproducible"}
)
_PATCH_FIXED_TOKENS: frozenset[str] = frozenset(
    {"patch_verified", "patched", "fixed", "not_reproduced", "not_reproducible"}
)
_PATCH_REPRODUCED_TOKENS: frozenset[str] = frozenset(
    {"patch_bypassed", "still_vulnerable", "reproduced", "reproducible", "bypassed"}
)


# ---------------------------------------------------------------------------
# Bounded / JSON-safe helpers
# ---------------------------------------------------------------------------


def _bounded_text(value: Any, limit: int = _MAX_TEXT_CHARS) -> str:
    """Return ``value`` as a deterministic, length-bounded string."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    try:
        text = value if isinstance(value, str) else str(value)
    except Exception:  # pragma: no cover - defensive against hostile __str__
        return ""
    return text[: max(0, int(limit))]


def _bounded_hashes(value: Any) -> list[str]:
    """Normalize an evidence-hash collection into a bounded, de-duplicated list."""
    if value is None:
        return []
    if isinstance(value, (str, bytes)):
        value = [value]
    if not isinstance(value, Iterable):
        return []
    hashes: list[str] = []
    for item in value:
        if len(hashes) >= _MAX_EVIDENCE_HASHES:
            break
        text = _bounded_text(item, _MAX_HASH_CHARS)
        if text and text not in hashes:
            hashes.append(text)
    return hashes


def _bounded_items(value: Any, limit: int = _MAX_EVIDENCE_HASHES) -> list[str]:
    """Normalize an arbitrary iterable into a bounded list of strings."""
    if value is None:
        return []
    if isinstance(value, (str, bytes)):
        value = [value]
    if not isinstance(value, Iterable):
        return []
    items: list[str] = []
    for item in value:
        if len(items) >= limit:
            break
        text = _bounded_text(item, _MAX_TEXT_CHARS)
        if text:
            items.append(text)
    return items


def _json_safe(value: Any) -> Any:
    """Return a JSON-round-trippable, key-sorted copy of ``value`` (never raises)."""
    try:
        return json.loads(json.dumps(value, ensure_ascii=False, default=str, sort_keys=True))
    except (TypeError, ValueError):
        return _bounded_text(value)


def _loads_dict(raw: Any) -> dict[str, Any]:
    """Decode a persisted JSON object column, tolerating legacy/garbage values."""
    if isinstance(raw, Mapping):
        return dict(raw)
    try:
        parsed = json.loads(str(raw or "{}"))
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _outcome_field(outcome: Any, name: str, default: Any = None) -> Any:
    """Read a field from a :class:`VerificationOutcome` or a plain result mapping."""
    if isinstance(outcome, Mapping):
        return outcome.get(name, default)
    return getattr(outcome, name, default)


def _verdict_token(outcome: Any) -> str:
    """Return the verifier verdict as a lower-case string (enum/str/dict tolerant)."""
    raw = _outcome_field(outcome, "verdict")
    if hasattr(raw, "value"):
        raw = raw.value
    return _bounded_text(raw, 100).strip().lower()


def _wants_patch_verification(payload: Any) -> bool:
    """Return True when the finding payload explicitly asks for patch/remediation verification."""
    if not isinstance(payload, Mapping):
        return False
    for key in _PATCH_INDICATORS:
        value = payload.get(key)
        if isinstance(value, bool):
            if value:
                return True
            continue
        if value not in (None, "", [], {}):
            return True
    for key in ("retest_mode", "verification_mode"):
        if _bounded_text(payload.get(key), 64).strip().lower() in _PATCH_MODES:
            return True
    verification = payload.get("verification")
    if isinstance(verification, Mapping):
        if _bounded_text(verification.get("mode"), 64).strip().lower() in _PATCH_MODES:
            return True
    return False


class RetestService:
    """Request, execute, list, and stop independent finding retests.

    The service is synchronous and stdlib-only: a retest is executed inline by
    :meth:`run` (callers that need background execution drive it from their own
    queue — no threads are started here).  Construction is cheap and idempotent
    with respect to schema creation.
    """

    def __init__(self, store: StateStore, verifier: Any, exploration_graph: Any) -> None:
        self.store = store
        self.verifier = verifier
        self.exploration_graph = exploration_graph
        ensure_retest_schema(store)

    # -- schema ------------------------------------------------------------
    def ensure_schema(self) -> None:
        """Expose schema creation for callers that construct the service manually."""
        ensure_retest_schema(self.store)

    # -- public API --------------------------------------------------------
    def create(
        self,
        finding_id: str,
        requested_by: str = "operator",
        note: str = "",
    ) -> dict[str, Any]:
        """Snapshot a FINDING and queue a pending retest for it.

        Raises :class:`ValidationError` when the node does not exist, is not a
        FINDING, or already has an active (``pending``/``running``) retest.  The
        snapshot is an immutable JSON copy of the finding as it looked at request
        time, so later evidence/graph mutations cannot rewrite the retest basis.
        """
        finding_id = _bounded_text(finding_id, _MAX_HASH_CHARS).strip()
        if not finding_id:
            raise ValidationError("finding_id is required for a retest.")
        node = self.exploration_graph.get_node(finding_id)
        if node is None:
            raise ValidationError(f"Unknown exploration node: {finding_id}")
        if node.node_type != ExplorationNodeType.FINDING:
            raise ValidationError(
                f"Node {finding_id} is not a FINDING ({node.node_type.value}); retests require a finding."
            )

        actor = _bounded_text(requested_by, 200).strip() or "operator"
        snapshot = self._build_snapshot(node, note)
        retest_id = new_id("rts")
        now = utc_now_iso()
        try:
            with self.store.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO finding_retests
                    (retest_id, finding_id, task_id, requested_by, status, verdict,
                     snapshot_json, result_json, conversation_id, created_at,
                     started_at, finished_at)
                    VALUES (?, ?, ?, ?, 'pending', '', ?, '{}', '', ?, '', '')
                    """,
                    (
                        retest_id,
                        node.node_id,
                        node.task_id,
                        actor,
                        json.dumps(snapshot, ensure_ascii=False, sort_keys=True),
                        now,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise ValidationError(
                f"An active retest already exists for finding {node.node_id}."
            ) from exc

        self.store.record_audit(
            task_id=node.task_id,
            actor=actor,
            event_type="finding_retest_created",
            payload={
                "retest_id": retest_id,
                "finding_id": node.node_id,
                "note": _bounded_text(note, _MAX_NOTE_CHARS),
            },
        )
        row = self.get(retest_id)
        if row is None:  # pragma: no cover - only possible on storage failure
            raise ValidationError(f"Retest {retest_id} was not persisted.")
        return row

    def run(self, retest_id: str) -> dict[str, Any]:
        """Execute a pending retest against the Independent Verifier.

        Verifier failures are converted into a ``failed`` row (``result.error``)
        instead of propagating: a retest is a recorded audit artifact, so it must
        always reach a terminal state even when the verifier itself crashes.
        Outcomes map to ``reproduced`` / ``fixed`` / ``inconclusive`` (see the
        module docstring) and the row becomes ``completed``.
        """
        row = self._require(retest_id)
        if row["status"] != "pending":
            raise ValidationError(
                f"Retest {row['retest_id']} cannot run from status '{row['status']}'."
            )

        started_at = utc_now_iso()
        with self.store.transaction() as conn:
            cursor = conn.execute(
                """
                UPDATE finding_retests
                SET status = 'running', started_at = ?
                WHERE retest_id = ? AND status = 'pending'
                """,
                (started_at, row["retest_id"]),
            )
            if cursor.rowcount == 0:
                raise ValidationError(
                    f"Retest {row['retest_id']} is no longer pending; it was run or stopped concurrently."
                )

        row = self._require(retest_id)
        finding_id = str(row["finding_id"])
        snapshot = row["snapshot"]
        payload = snapshot.get("payload") if isinstance(snapshot.get("payload"), Mapping) else {}
        mode = "patch" if _wants_patch_verification(payload) else "finding"
        self._record_audit(
            row,
            "finding_retest_started",
            {"retest_id": row["retest_id"], "finding_id": finding_id, "mode": mode},
        )

        try:
            if mode == "patch":
                patch_probe = payload.get("patch_probe")
                functional_probe = payload.get("functional_probe")
                outcome = self.verifier.verify_patch(
                    finding_id,
                    patch_probe=patch_probe if isinstance(patch_probe, Mapping) else None,
                    functional_probe=functional_probe if isinstance(functional_probe, Mapping) else None,
                )
                result = self._map_patch_outcome(outcome)
            else:
                outcome = self.verifier.verify_finding(finding_id)
                result = self._map_finding_outcome(outcome)
        except Exception as exc:  # noqa: BLE001 - verifier failures are recorded, never raised
            result = {
                "mode": mode,
                "verdict": "inconclusive",
                "verifier_verdict": "",
                "reason": _bounded_text(f"Verifier raised {type(exc).__name__}: {exc}", _MAX_REASON_CHARS),
                "error": _bounded_text(f"{type(exc).__name__}: {exc}", _MAX_REASON_CHARS),
                "verifier_session_id": "",
                "evidence_hashes": [],
                "finding_id": finding_id,
            }
            failed = self._finish(
                row["retest_id"], status="failed", verdict="inconclusive", result=result
            )
            self._record_audit(
                failed,
                "finding_retest_failed",
                {
                    "retest_id": failed["retest_id"],
                    "finding_id": finding_id,
                    "mode": mode,
                    "error": result["error"],
                },
            )
            return failed

        result["finding_id"] = finding_id
        completed = self._finish(
            row["retest_id"], status="completed", verdict=result["verdict"], result=result
        )
        self._record_audit(
            completed,
            "finding_retest_completed",
            {
                "retest_id": completed["retest_id"],
                "finding_id": finding_id,
                "mode": mode,
                "verdict": completed["verdict"],
                "verifier_session_id": result.get("verifier_session_id", ""),
                "evidence_hashes": list(result.get("evidence_hashes") or []),
            },
        )
        return completed

    def stop(self, retest_id: str) -> dict[str, Any]:
        """Mark an active retest as ``stopped``; terminal retests are returned unchanged."""
        row = self._require(retest_id)
        if row["status"] not in ACTIVE_RETEST_STATUSES:
            return row
        finished_at = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE finding_retests
                SET status = 'stopped', finished_at = ?
                WHERE retest_id = ? AND status IN ('pending', 'running')
                """,
                (finished_at, row["retest_id"]),
            )
        stopped = self._require(row["retest_id"])
        self._record_audit(
            stopped,
            "finding_retest_stopped",
            {"retest_id": stopped["retest_id"], "finding_id": stopped["finding_id"]},
        )
        return stopped

    def list(
        self,
        finding_id: str = "",
        status: str = "",
        limit: int = DEFAULT_RETEST_LIMIT,
    ) -> list[dict[str, Any]]:
        """Return retests newest-first, optionally filtered by finding and/or status."""
        sql = "SELECT * FROM finding_retests"
        clauses: list[str] = []
        params: list[Any] = []
        if str(finding_id or "").strip():
            clauses.append("finding_id = ?")
            params.append(str(finding_id).strip())
        if str(status or "").strip():
            clauses.append("status = ?")
            params.append(str(status).strip())
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
        params.append(self._coerce_limit(limit))
        return [self._row_to_public(row) for row in self.store.fetchall(sql, tuple(params))]

    def get(self, retest_id: str) -> dict[str, Any] | None:
        """Return one retest row with decoded ``snapshot``/``result`` views, or None."""
        row = self.store.fetchone(
            "SELECT * FROM finding_retests WHERE retest_id = ?", (_bounded_text(retest_id, 128),)
        )
        return self._row_to_public(row) if row else None

    def active_for_finding(self, finding_id: str) -> dict[str, Any] | None:
        """Return the single active retest for a finding, if one exists."""
        row = self.store.fetchone(
            """
            SELECT * FROM finding_retests
            WHERE finding_id = ? AND status IN ('pending', 'running')
            ORDER BY created_at DESC, rowid DESC
            LIMIT 1
            """,
            (_bounded_text(finding_id, _MAX_HASH_CHARS),),
        )
        return self._row_to_public(row) if row else None

    # -- internals ---------------------------------------------------------
    @staticmethod
    def _snapshot_evidence(node: ExplorationNode) -> tuple[dict[str, Any], list[str]]:
        evidence = node.evidence
        if evidence is None:
            return {}, []
        meta = {
            "source": _bounded_text(evidence.source, 500),
            "strength": evidence.strength.value,
            "confidence": float(evidence.confidence),
            "invalidation_conditions": _bounded_text(evidence.invalidation_conditions),
            "exclusion_basis": _bounded_text(evidence.exclusion_basis),
        }
        return meta, _bounded_hashes(evidence.evidence_hashes)

    @classmethod
    def _build_snapshot(cls, node: ExplorationNode, note: str) -> dict[str, Any]:
        payload = node.payload if isinstance(node.payload, Mapping) else {}
        evidence_meta, evidence_hashes = cls._snapshot_evidence(node)
        if not evidence_hashes:
            evidence_hashes = _bounded_hashes(payload.get("evidence_hashes"))
        verification = payload.get("verification")
        verifier_verdict = ""
        if isinstance(verification, Mapping):
            verifier_verdict = _bounded_text(verification.get("verdict"), 100)
        return {
            "finding_id": node.node_id,
            "task_id": node.task_id,
            "title": _bounded_text(node.title),
            "summary": _bounded_text(node.summary),
            "status": node.status.value,
            "payload": _json_safe(dict(payload)),
            "evidence_hashes": evidence_hashes,
            "evidence": evidence_meta,
            "verifier_verdict": verifier_verdict,
            "note": _bounded_text(note, _MAX_NOTE_CHARS),
        }

    @classmethod
    def _map_finding_outcome(cls, outcome: Any) -> dict[str, Any]:
        """Map a ``verify_finding`` outcome to a retest verdict record."""
        token = _verdict_token(outcome)
        if token in _FINDING_REPRODUCED_TOKENS:
            verdict = "reproduced"
        elif token in _FINDING_FIXED_TOKENS:
            verdict = "fixed"
        else:
            verdict = "inconclusive"
        return {
            "mode": "finding",
            "verdict": verdict,
            "verifier_verdict": token,
            "reason": _bounded_text(_outcome_field(outcome, "reason"), _MAX_REASON_CHARS),
            "verifier_session_id": _bounded_text(
                _outcome_field(outcome, "verifier_session_id"), _MAX_HASH_CHARS
            ),
            "evidence_hashes": _bounded_hashes(_outcome_field(outcome, "evidence_hashes")),
            "missing_evidence": _bounded_items(_outcome_field(outcome, "missing_evidence")),
            "repro_action_id": _bounded_text(_outcome_field(outcome, "repro_action_id"), _MAX_HASH_CHARS),
        }

    @classmethod
    def _map_patch_outcome(cls, outcome: Any) -> dict[str, Any]:
        """Map a ``verify_patch`` result dict to a retest verdict record."""
        token = _verdict_token(outcome)
        if token in _PATCH_FIXED_TOKENS:
            verdict = "fixed"
        elif token in _PATCH_REPRODUCED_TOKENS:
            verdict = "reproduced"
        else:
            verdict = "inconclusive"
        reason = _outcome_field(outcome, "summary") or _outcome_field(outcome, "reason") or ""
        return {
            "mode": "patch",
            "verdict": verdict,
            "verifier_verdict": token,
            "reason": _bounded_text(reason, _MAX_REASON_CHARS),
            "verifier_session_id": _bounded_text(
                _outcome_field(outcome, "verifier_session_id"), _MAX_HASH_CHARS
            ),
            "evidence_hashes": _bounded_hashes(_outcome_field(outcome, "evidence_hashes")),
            "still_vulnerable": bool(_outcome_field(outcome, "still_vulnerable", False)),
            "functional_ok": bool(_outcome_field(outcome, "functional_ok", True)),
            "fact_node_id": _bounded_text(_outcome_field(outcome, "fact_node_id"), _MAX_HASH_CHARS),
        }

    def _finish(
        self,
        retest_id: str,
        *,
        status: str,
        verdict: str,
        result: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Persist a terminal status/verdict/result and return the updated public row."""
        if status not in TERMINAL_RETEST_STATUSES:  # pragma: no cover - internal guard
            raise ValidationError(f"Invalid terminal retest status: {status}")
        now = utc_now_iso()
        result_json = json.dumps(dict(result), ensure_ascii=False, sort_keys=True, default=str)
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE finding_retests
                SET status = ?, verdict = ?, result_json = ?, finished_at = ?
                WHERE retest_id = ?
                """,
                (status, verdict, result_json, now, retest_id),
            )
        updated = self.get(retest_id)
        if updated is None:  # pragma: no cover - only possible on storage failure
            raise ValidationError(f"Unknown retest: {retest_id}")
        return updated

    def _require(self, retest_id: Any) -> dict[str, Any]:
        row = self.get(retest_id) if isinstance(retest_id, str) else None
        if row is None:
            raise ValidationError(f"Unknown retest: {_bounded_text(retest_id, _MAX_HASH_CHARS)}")
        return row

    def _record_audit(self, row: Mapping[str, Any], event_type: str, payload: dict[str, Any]) -> None:
        self.store.record_audit(
            task_id=str(row.get("task_id") or ""),
            actor=str(row.get("requested_by") or "operator"),
            event_type=event_type,
            payload=payload,
        )

    @staticmethod
    def _coerce_limit(limit: Any) -> int:
        try:
            value = int(limit)
        except (TypeError, ValueError):
            value = DEFAULT_RETEST_LIMIT
        return max(1, min(value, MAX_RETEST_LIMIT))

    @staticmethod
    def _row_to_public(row: Mapping[str, Any]) -> dict[str, Any]:
        snapshot = _loads_dict(row.get("snapshot_json"))
        result = _loads_dict(row.get("result_json"))
        return {
            "retest_id": str(row.get("retest_id") or ""),
            "finding_id": str(row.get("finding_id") or ""),
            "task_id": str(row.get("task_id") or ""),
            "requested_by": str(row.get("requested_by") or ""),
            "status": str(row.get("status") or ""),
            "verdict": str(row.get("verdict") or ""),
            "snapshot": snapshot,
            "result": result,
            "snapshot_json": str(row.get("snapshot_json") or ""),
            "result_json": str(row.get("result_json") or ""),
            "note": str(snapshot.get("note") or ""),
            "conversation_id": str(row.get("conversation_id") or ""),
            "created_at": str(row.get("created_at") or ""),
            "started_at": str(row.get("started_at") or ""),
            "finished_at": str(row.get("finished_at") or ""),
        }
