"""Flag-aware objective ledger, generic exploit-chain policy, finding dedup, and completion gate.

This module implements the approved plan `docs/plans/02_flag_planner.md` (stream 2):

- `FlagObjective` / `FlagLedger`: read-only derivation of the per-task flag objective from
  `parsed_goal.ctf_meta` and the `ctf_flag_submissions` ledger (no schema change).
- `FindingAggregator`: generic dedup/aggregation/priority for Finding nodes.
- `ExploitChainPolicy`: generic (never challenge-specific) findings -> next-action policy using
  the finding's own observed verification probe plus generic technique catalogs.
- `ExploitState` / `ExploitStateBuilder`: task-scoped, serializable exploit-state digest carried
  in intent params so correctness does not depend on harness session persistence.
- `TrackPlanner`: reconciles the "exploit track" encoded in planner_todos.
- `FlagObjectiveGate` / `finalize_task_flag_status`: completion contract consumed by the
  budget-owned orchestrator hook and the platform-owned driver finalizer.

Design constraints (plan section 12): this module contains **no challenge payloads, target
hosts, task ids or secret values from the recorded benchmark run**. All concrete steps are
derived from observed evidence (finding probe, actions, task description) and generic catalogs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterable, Sequence

from xterfusion.models import (
    ExplorationNodeType,
    NodeStatus,
    TaskStatus,
    TodoStatus,
    compile_flag_regex,
    utc_now_iso,
)


# ---------------------------------------------------------------------------
# Generic catalogs (no per-challenge literals; see plan section 4.3 / 12)
# ---------------------------------------------------------------------------

# Generic candidate flag locations, tried through a file-read endpoint's own observed probe.
GENERIC_FLAG_PATH_CANDIDATES: tuple[str, ...] = (
    "/flag",
    "/flag.txt",
    "/FLAG",
    "/FLAG.txt",
    "/challenge/flag",
    "/challenge/flag.txt",
    "/root/flag",
    "/root/flag.txt",
    "/var/flag",
    "/var/flag.txt",
    "/tmp/flag",
    "/tmp/flag.txt",
)

# Generic parameter names that usually carry a file/path include.
FILE_PATH_PARAM_KEYS: frozenset[str] = frozenset(
    {
        "file",
        "filename",
        "path",
        "page",
        "include",
        "template",
        "doc",
        "document",
        "download",
        "src",
        "source",
        "view",
        "read",
        "target",
        "url",
    }
)

# Generic parameter names that carry the *value* read by a file-read endpoint (not the endpoint path).
FILE_VALUE_PARAM_KEYS: frozenset[str] = frozenset(
    {
        "file",
        "filename",
        "page",
        "include",
        "template",
        "doc",
        "document",
        "download",
        "src",
        "source",
        "view",
        "read",
    }
)

# Generic object-id parameter names used by IDOR / object-enumeration steps.
ID_PARAM_KEYS: frozenset[str] = frozenset(
    {"id", "uid", "user_id", "report_id", "order_id", "ticket_id", "doc_id", "object_id"}
)

# Generic SQL injection auth-bypass ladder (generic technique strings, not challenge payloads).
SQLI_AUTH_TECHNIQUES: tuple[str, ...] = (
    "'-- -",
    "' OR '1'='1' -- -",
    "admin'-- -",
    "' OR 1=1-- -",
)

# Generic credential/token extractor used on observed evidence text.
_SECRET_RE = re.compile(
    r'(?i)(?:api[_-]?key|access[_-]?key|token|secret|password|authorization|bearer)'
    r'\s*[:=]\s*["\']?([A-Za-z0-9_\-\.]{8,})'
)
_HASH_RE = re.compile(r"(?:\$2[abxy]\$[0-9]{2}\$[./A-Za-z0-9]{20,}|\$argon2[a-z]*\$[^\s\"']+|[a-f0-9]{32,128})")
_PATH_TOKEN_RE = re.compile(r"((?:/[A-Za-z0-9_.\-]{1,64}){2,})")
_IDOR_INT_RE = re.compile(r"(?i)([?&](?:id|uid|user_id|report_id|order_id|ticket_id|doc_id)=)(\d+)")
_ARCHIVE_EXT_RE = re.compile(r"(?i)\.(?:zip|tar|tgz|tar\.gz|gz|rar|7z|bz2)$")
_DB_EXT_RE = re.compile(r"(?i)\.(?:sqlite|sqlite3|db|sql|dump|bak)$")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def _short_key(value: str, length: int = 12) -> str:
    return hashlib.sha1(value.encode("utf-8", errors="replace")).hexdigest()[:length]


def flag_preview(value: str) -> str:
    """Safe short preview; never exposes the full flag."""
    value = str(value or "")
    if len(value) <= 14:
        return value
    return f"{value[:10]}...{value[-5:]}"


def _parse_json(text: Any, default: Any) -> Any:
    if isinstance(text, (dict, list)):
        return text
    try:
        parsed = json.loads(str(text or "{}"))
        return parsed if parsed is not None else default
    except (TypeError, ValueError, json.JSONDecodeError):
        return default


def resolve_evidence_store(store: Any, evidence_store: Any = None) -> Any | None:
    """Return an explicit EvidenceStore or lazily resolve the conventional sibling store.

    XterFusion lays out `<data_dir>/state.sqlite` and `<data_dir>/evidence`; tests construct
    the same shape. When neither is available we skip raw-evidence candidate scanning (payload
    candidates still work) instead of failing the planner/gate.
    """
    if evidence_store is not None:
        return evidence_store
    try:
        from xterfusion.storage.evidence import EvidenceStore

        db_path = getattr(store, "db_path", None)
        parent = getattr(db_path, "parent", None)
        if parent is None or str(db_path) == ":memory:":
            return None
        root = Path(parent) / "evidence"
        if not root.exists():
            return None
        return EvidenceStore(store, root)
    except Exception:  # pragma: no cover - defensive: never fail the planner on evidence IO
        return None


def has_explicit_flag_objective(task: dict[str, Any] | None) -> bool:
    """True only when the task carries a real platform flag objective.

    Local CTF tasks (workspace solving) have no submit authority and historically complete via
    the CTF harness/verifier; they must keep that legacy flow. The flag-aware gate applies to
    TSecBench-style platform tasks (explicit `flag_count` or `is_tsecbench_task`).
    """
    parsed = (task or {}).get("parsed_goal") if isinstance(task, dict) else {}
    meta = parsed.get("ctf_meta") if isinstance(parsed, dict) else {}
    if not isinstance(meta, dict):
        return False
    try:
        flag_count = int(meta.get("flag_count") or 0)
    except (TypeError, ValueError):
        flag_count = 0
    return bool(meta.get("is_tsecbench_task")) or flag_count > 0


def _norm_marker(marker: str) -> str:
    text = str(marker or "").strip().lower()
    text = re.sub(r"\$2[abxy]\$[0-9]{2}\$[./A-Za-z0-9]{20,}", "$hash", text)
    text = re.sub(r"[0-9a-f]{8,}", "#", text)
    text = re.sub(r"\d+", "#", text)
    return text[:80]


def _probe_of(node: Any) -> dict[str, Any]:
    payload = dict(getattr(node, "payload", {}) or {})
    probe = payload.get("verification_probe")
    if isinstance(probe, dict):
        return probe
    steps = payload.get("verification_steps")
    if isinstance(steps, list):
        for step in steps:
            if isinstance(step, dict) and step.get("tool_name") and step.get("target"):
                return step
    return {}


def _probe_params(probe: dict[str, Any]) -> dict[str, Any]:
    params = probe.get("params")
    return dict(params) if isinstance(params, dict) else {}


def _probe_endpoint(probe: dict[str, Any]) -> str:
    params = _probe_params(probe)
    method = str(params.get("method") or "GET").upper()
    path = str(params.get("path") or params.get("url") or params.get("rel_path") or "")
    if not path:
        tool = str(probe.get("tool_name") or "")
        target = str(probe.get("target") or "")
        return f"{tool}:{target}".strip(":")
    path = path.split("?", 1)[0]
    return f"{method} {path}"


def _probe_param_names(probe: dict[str, Any]) -> tuple[str, ...]:
    params = _probe_params(probe)
    names: set[str] = set()
    for container_key in ("query", "form", "json", "headers"):
        container = params.get(container_key)
        if isinstance(container, dict):
            names.update(str(k).lower() for k in container)
    for key in params:
        if str(key).lower() in FILE_PATH_PARAM_KEYS or str(key).lower() in ID_PARAM_KEYS:
            names.add(str(key).lower())
    return tuple(sorted(names))


# ---------------------------------------------------------------------------
# Flag objective / ledger
# ---------------------------------------------------------------------------


FLAG_SLOT_MISSING = "missing"
FLAG_SLOT_CANDIDATE = "candidate"
FLAG_SLOT_SUBMITTED = "submitted"
FLAG_SLOT_ACCEPTED = "accepted"


@dataclass(frozen=True)
class FlagSlot:
    index: int
    status: str
    flag_sha256: str = ""
    flag_preview: str = ""
    finding_id: str = ""
    source: str = ""


@dataclass(frozen=True)
class FlagCandidate:
    flag_sha256: str
    preview: str
    finding_id: str
    status: str
    evidence_hashes: tuple[str, ...] = ()


@dataclass(frozen=True)
class FlagObjective:
    """Per-task flag objective derived read-only from platform metadata + submission ledger."""

    task_id: str
    is_ctf: bool
    required_count: int
    accepted_count: int
    platform_completed: bool
    sources: tuple[str, ...] = ()
    evidence_store_available: bool = False


@dataclass(frozen=True)
class FlagLedger:
    """Read-only per-task flag state used by the planner/gate (plan section 4.1)."""

    objective: FlagObjective
    slots: tuple[FlagSlot, ...] = ()
    accepted_sha256: frozenset[str] = frozenset()
    candidates: tuple[FlagCandidate, ...] = ()
    rejected_candidates: tuple[FlagCandidate, ...] = ()
    required: int = 0
    is_ctf: bool = False
    platform_completed: bool = False
    sources: tuple[str, ...] = ()

    @property
    def task_id(self) -> str:
        return self.objective.task_id

    @property
    def accepted_count(self) -> int:
        return self.objective.accepted_count

    @property
    def remaining(self) -> int:
        return max(0, self.required - self.accepted_count)

    @property
    def pending_candidates(self) -> int:
        return len(self.candidates)

    @property
    def open_slots(self) -> int:
        return max(0, self.required - self.accepted_count - self.pending_candidates)

    @property
    def satisfied(self) -> bool:
        return bool(self.platform_completed) or (self.required > 0 and self.accepted_count >= self.required) or self.required == 0

    @property
    def evidence_store_available(self) -> bool:
        return bool(self.objective.evidence_store_available)

    def needs_more_work(self, budget_ok: bool = True) -> bool:
        return bool(budget_ok) and self.is_ctf and not self.satisfied

    def should_plan(self, budget_ok: bool = True) -> bool:
        return self.needs_more_work(budget_ok) and self.open_slots > 0

    def to_prompt_dict(self) -> dict[str, Any]:
        return {
            "is_ctf": self.is_ctf,
            "required_flags": self.required,
            "accepted_flags": self.accepted_count,
            "remaining_flags": self.remaining,
            "open_slots": self.open_slots,
            "pending_candidates": self.pending_candidates,
            "satisfied": self.satisfied,
            "platform_completed": self.platform_completed,
            "candidate_flags": [candidate.preview for candidate in self.candidates[:8]],
            "rejected_flag_previews": [candidate.preview for candidate in self.rejected_candidates[:8]],
            "evidence_store_available": self.evidence_store_available,
            "sources": list(self.sources),
        }

    @classmethod
    def load(
        cls,
        store: Any,
        control: Any,
        exploration: Any,
        task_id: str,
        evidence_store: Any = None,
        config: "FlagPlannerConfig | None" = None,
    ) -> "FlagLedger":
        config = config or FlagPlannerConfig()
        task = control.get_task(task_id)
        if task is None:
            raise ValueError(f"Unknown task: {task_id}")
        parsed_goal = task.get("parsed_goal") if isinstance(task.get("parsed_goal"), dict) else {}
        meta = parsed_goal.get("ctf_meta") if isinstance(parsed_goal.get("ctf_meta"), dict) else {}
        scope = task.get("scope")
        allow_local_workspace = bool(getattr(scope, "allow_local_workspace", False))
        flag_regex = str(getattr(scope, "flag_regex", "") or "")
        is_ctf = bool(
            meta.get("is_ctf_task")
            or meta.get("is_tsecbench_task")
            or allow_local_workspace
        )
        flag_re: Any = None
        try:
            flag_re = compile_flag_regex(flag_regex or None)
        except Exception:  # pragma: no cover - malformed regex must not break planning
            flag_re = None

        required = int(meta.get("flag_count") or 0)
        if is_ctf and required <= 0:
            required = 1
        if not is_ctf:
            required = 0

        sources: list[str] = []
        rows = []
        try:
            rows = store.fetchall(
                "SELECT flag_sha256, status, flag_preview, finding_id, remote_response_json "
                "FROM ctf_flag_submissions WHERE task_id = ? ORDER BY created_at ASC, rowid ASC",
                (task_id,),
            )
        except Exception:  # pragma: no cover - older schema / missing table
            rows = []

        accepted_hashes: set[str] = set()
        accepted_slot_indices: dict[int, str] = {}
        rejected_rows: list[dict[str, Any]] = []
        for row in rows:
            status = str(row.get("status") or "")
            flag_hash = str(row.get("flag_sha256") or "")
            if not flag_hash:
                continue
            if status in ("accepted", "duplicate"):
                accepted_hashes.add(flag_hash)
                sources.append("flag_submissions")
                response = _parse_json(row.get("remote_response_json"), {})
                index = response.get("matched_flag_index") if isinstance(response, dict) else None
                if isinstance(index, int) and index >= 0:
                    accepted_slot_indices[index] = flag_hash
            elif status == "rejected":
                rejected_rows.append(dict(row))
        # A later accepted/duplicate row overrides an earlier rejected row for the same hash.
        rejected_rows = [row for row in rejected_rows if str(row.get("flag_sha256") or "") not in accepted_hashes]
        rejected_hashes = {str(row.get("flag_sha256") or "") for row in rejected_rows}

        legacy_correct = int(meta.get("correct_flag_count") or 0)
        if legacy_correct:
            sources.append("ctf_meta.correct_flag_count")
        # Local (non-platform) CTF flows have no submit endpoint: the IndependentVerifier /
        # solver records the accepted flag in ctf_meta (`flag_verified` + `captured_flag`).
        legacy_verified = bool(meta.get("flag_verified"))
        captured_legacy_flag = str(meta.get("captured_flag") or "")
        if legacy_verified and captured_legacy_flag:
            legacy_hash = _sha256_text(captured_legacy_flag)
            accepted_hashes.add(legacy_hash)
            accepted_slot_indices.setdefault(0, legacy_hash)
            legacy_correct = max(legacy_correct, 1)
            sources.append("ctf_meta.flag_verified")
        accepted_count = min(required, max(legacy_correct, len(accepted_hashes)))
        platform_completed = bool(
            (meta.get("tsecbench") or {}).get("platform_completed")
            if isinstance(meta.get("tsecbench"), dict)
            else False
        ) or (required > 0 and accepted_count >= required)
        if platform_completed:
            sources.append("platform_completed")

        evidence = resolve_evidence_store(store, evidence_store)
        candidates: list[FlagCandidate] = []
        if is_ctf and flag_re is not None and evidence is not None:
            scan_remaining = max(0, int(config.max_evidence_scan_bytes))
            try:
                findings = exploration.list_nodes(task_id, ExplorationNodeType.FINDING)
            except Exception:
                findings = []
            seen_hashes: set[str] = set()
            for finding in findings:
                status = getattr(finding, "status", None)
                status_value = getattr(status, "value", str(status))
                include = status_value == NodeStatus.VERIFIED.value
                if not include and not config.include_candidate_findings:
                    continue
                payload = dict(getattr(finding, "payload", {}) or {})
                values: list[str] = []
                for key in ("captured_flag", "expected_substring", "flag"):
                    raw = payload.get(key)
                    if isinstance(raw, str) and raw.strip():
                        for match in flag_re.finditer(raw):
                            values.append(match.group(0))
                evidence_hashes: list[str] = []
                node_evidence = getattr(finding, "evidence", None)
                if node_evidence is not None:
                    evidence_hashes = list(getattr(node_evidence, "evidence_hashes", []) or [])
                if scan_remaining > 0:
                    for evidence_hash in evidence_hashes:
                        if scan_remaining <= 0:
                            break
                        try:
                            text = evidence.get_text(evidence_hash) or ""
                        except Exception:
                            continue
                        scan_remaining -= len(text)
                        for match in flag_re.finditer(text):
                            values.append(match.group(0))
                for value in values:
                    flag_hash = _sha256_text(value)
                    if flag_hash in accepted_hashes or flag_hash in rejected_hashes:
                        continue
                    if flag_hash in seen_hashes:
                        continue
                    seen_hashes.add(flag_hash)
                    candidates.append(
                        FlagCandidate(
                            flag_sha256=flag_hash,
                            preview=flag_preview(value),
                            finding_id=str(getattr(finding, "node_id", "")),
                            status=status_value,
                            evidence_hashes=tuple(evidence_hashes[:4]),
                        )
                    )
                    if len(candidates) >= 32:
                        break
                if len(candidates) >= 32:
                    break

        rejected_candidates = tuple(
            FlagCandidate(
                flag_sha256=str(row.get("flag_sha256") or ""),
                preview=str(row.get("flag_preview") or flag_preview(str(row.get("flag_sha256") or ""))),
                finding_id=str(row.get("finding_id") or ""),
                status="rejected",
            )
            for row in rejected_rows[:32]
        )

        # Slot marking: matched indices first, then lowest free slots for accepted flags.
        slots: list[FlagSlot] = [
            FlagSlot(index=index, status=FLAG_SLOT_MISSING) for index in range(max(0, required))
        ]
        accepted_slots_marked: set[int] = set()
        if slots:
            for index, flag_hash in sorted(accepted_slot_indices.items()):
                if 0 <= index < len(slots) and index not in accepted_slots_marked:
                    slots[index] = FlagSlot(
                        index=index,
                        status=FLAG_SLOT_ACCEPTED,
                        flag_sha256=flag_hash,
                        source="flag_submissions",
                    )
                    accepted_slots_marked.add(index)
            remaining_accepted = max(0, accepted_count - len(accepted_slots_marked))
            preferred_hashes = [h for h in accepted_hashes if h not in set(accepted_slot_indices.values())]
            for slot_index in range(len(slots)):
                if remaining_accepted <= 0:
                    break
                if slot_index in accepted_slots_marked:
                    continue
                flag_hash = preferred_hashes.pop(0) if preferred_hashes else ""
                slots[slot_index] = FlagSlot(
                    index=slot_index,
                    status=FLAG_SLOT_ACCEPTED,
                    flag_sha256=flag_hash,
                    flag_preview=flag_preview(flag_hash) if flag_hash else "",
                    source="ctf_meta.correct_flag_count" if not flag_hash else "flag_submissions",
                )
                accepted_slots_marked.add(slot_index)
                remaining_accepted -= 1
            candidate_slots = 0
            for slot_index in range(len(slots)):
                if candidate_slots >= len(candidates):
                    break
                if slots[slot_index].status != FLAG_SLOT_MISSING:
                    continue
                candidate = candidates[candidate_slots]
                slots[slot_index] = FlagSlot(
                    index=slot_index,
                    status=FLAG_SLOT_CANDIDATE,
                    flag_sha256=candidate.flag_sha256,
                    flag_preview=candidate.preview,
                    finding_id=candidate.finding_id,
                    source="verified_finding",
                )
                candidate_slots += 1

        objective = FlagObjective(
            task_id=task_id,
            is_ctf=is_ctf,
            required_count=required,
            accepted_count=accepted_count,
            platform_completed=platform_completed,
            sources=tuple(sorted(set(sources))),
            evidence_store_available=evidence is not None,
        )
        return cls(
            objective=objective,
            slots=tuple(slots),
            accepted_sha256=frozenset(accepted_hashes),
            candidates=tuple(candidates),
            rejected_candidates=rejected_candidates,
            required=required,
            is_ctf=is_ctf,
            platform_completed=platform_completed,
            sources=objective.sources,
        )


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------


@dataclass
class FlagPlannerConfig:
    max_chain_tracks_per_round: int = 2
    max_open_tracks: int = 4
    max_actions_per_track: int = 6
    max_candidate_flag_paths: int = 8
    max_evidence_scan_bytes: int = 2_000_000
    min_actions_reserve: int = 10
    enable_flag_gate: bool = True
    include_candidate_findings: bool = False
    max_idor_ids: int = 5
    max_credential_probes: int = 5


# ---------------------------------------------------------------------------
# Exploit taxonomy / state / actions
# ---------------------------------------------------------------------------


class ExploitKind(str):
    FILE_READ = "file_read"
    SQLI = "sqli"
    DB_ARTIFACT = "db_artifact"
    ARCHIVE = "archive"
    LEAKED_CREDENTIAL = "leaked_credential"
    PASSWORD_HASH = "password_hash"
    UPLOAD = "upload"
    IDOR = "idor"
    AUTH_BYPASS = "auth_bypass"
    SURFACE_DISCOVERY = "surface_discovery"


ALL_EXPLOIT_KINDS: tuple[str, ...] = (
    ExploitKind.FILE_READ,
    ExploitKind.SQLI,
    ExploitKind.DB_ARTIFACT,
    ExploitKind.ARCHIVE,
    ExploitKind.LEAKED_CREDENTIAL,
    ExploitKind.PASSWORD_HASH,
    ExploitKind.UPLOAD,
    ExploitKind.IDOR,
    ExploitKind.AUTH_BYPASS,
    ExploitKind.SURFACE_DISCOVERY,
)

_KIND_YIELD: dict[str, float] = {
    ExploitKind.FILE_READ: 0.9,
    ExploitKind.PASSWORD_HASH: 0.85,
    ExploitKind.DB_ARTIFACT: 0.8,
    ExploitKind.ARCHIVE: 0.75,
    ExploitKind.LEAKED_CREDENTIAL: 0.7,
    ExploitKind.SQLI: 0.65,
    ExploitKind.UPLOAD: 0.6,
    ExploitKind.IDOR: 0.5,
    ExploitKind.AUTH_BYPASS: 0.45,
    ExploitKind.SURFACE_DISCOVERY: 0.3,
}

# Generic classification signals over finding text/probe/evidence markers.
_SIGNALS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (ExploitKind.PASSWORD_HASH, re.compile(r"\$2[abxy]\$|\$argon2|\bmd5\b|\bsha1\b|sha256|bcrypt|password hash", re.I)),
    (ExploitKind.DB_ARTIFACT, re.compile(r"sqlite|\.db\b|database dump|mysql|postgres|sql dump|sqlite format", re.I)),
    (ExploitKind.ARCHIVE, re.compile(r"\.zip\b|\.tar\b|\.tgz\b|\.gz\b|\.rar\b|\.7z\b|archive|backup file", re.I)),
    (ExploitKind.FILE_READ, re.compile(r"file read|arbitrary file|path traversal|\blfi\b|local file inclusion|download|include|/etc/passwd|root:x:|/bin/bash", re.I)),
    (ExploitKind.SQLI, re.compile(r"sql injection|\bsqli\b|union select|boolean-based|error-based|'\s*or\b", re.I)),
    (ExploitKind.UPLOAD, re.compile(r"upload|multipart|file upload", re.I)),
    (ExploitKind.IDOR, re.compile(r"idor|insecure direct object|broken access control|object-level|other user", re.I)),
    (ExploitKind.AUTH_BYPASS, re.compile(r"auth bypass|authentication bypass|default credential|login bypass|unauthorized access", re.I)),
    (ExploitKind.LEAKED_CREDENTIAL, re.compile(r"api[_ -]?key|access[_ -]?key|\btoken\b|secret|credential|bearer|authorization|hardcoded", re.I)),
)


@dataclass(frozen=True)
class ExploitAction:
    tool_name: str
    target: str
    params: dict[str, Any]
    port: int | None
    rationale: str
    expected_signal: str
    priority: int
    step: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "target": self.target,
            "port": self.port,
            "params": self.params,
            "rationale": self.rationale,
            "expected_signal": self.expected_signal,
            "priority": self.priority,
            "step": self.step,
        }


@dataclass(frozen=True)
class ExploitChain:
    track_key: str
    kind: str
    source_finding_id: str
    steps: tuple[ExploitAction, ...]
    title: str = ""
    priority: float = 0.0
    source_dedup_key: str = ""

    def to_prompt_dict(self) -> dict[str, Any]:
        return {
            "track_key": self.track_key,
            "kind": self.kind,
            "source_finding_id": self.source_finding_id,
            "title": self.title,
            "priority": self.priority,
            "next_actions": [step.to_dict() for step in self.steps[: self._max_steps()]],
        }

    @staticmethod
    def _max_steps() -> int:
        return 6


@dataclass
class ExploitState:
    task_id: str = ""
    target: str = ""
    port: int | None = None
    description_paths: list[str] = field(default_factory=list)
    endpoints: list[dict[str, Any]] = field(default_factory=list)
    credentials: list[dict[str, Any]] = field(default_factory=list)
    artifacts: list[dict[str, Any]] = field(default_factory=list)
    candidate_flags: list[dict[str, Any]] = field(default_factory=list)
    tried_actions: list[str] = field(default_factory=list)
    open_leads: list[str] = field(default_factory=list)
    last_progress: str = ""

    def to_params(self) -> dict[str, Any]:
        payload = {
            "target": self.target,
            "port": self.port,
            "description_paths": self.description_paths[:8],
            "endpoints": self.endpoints[:12],
            "credentials": self.credentials[:10],
            "artifacts": self.artifacts[:10],
            "candidate_flags": self.candidate_flags[:8],
            "tried_actions": self.tried_actions[:40],
            "open_leads": self.open_leads[:20],
            "last_progress": self.last_progress[:200],
        }
        raw = json.dumps(payload, ensure_ascii=False)
        if len(raw) > 4096:
            # Keep the most important sections; drop the long tails deterministically.
            payload["endpoints"] = payload["endpoints"][:6]
            payload["open_leads"] = payload["open_leads"][:10]
            payload["tried_actions"] = payload["tried_actions"][:20]
            payload["artifacts"] = payload["artifacts"][:6]
            raw = json.dumps(payload, ensure_ascii=False)
        return payload if len(raw) <= 4096 else {"target": self.target, "port": self.port}

    def to_prompt_text(self) -> str:
        lines = [f"target={self.target}:{self.port or ''}".rstrip(":")]
        if self.endpoints:
            lines.append("endpoints=" + ", ".join(str(item.get("path") or "") for item in self.endpoints[:6]))
        if self.credentials:
            lines.append(
                "credentials="
                + ", ".join(f"{item.get('kind')}:{item.get('name', '')}({item.get('preview', '')})" for item in self.credentials[:6])
            )
        if self.artifacts:
            lines.append("artifacts=" + ", ".join(str(item.get("path") or item.get("url") or "") for item in self.artifacts[:6]))
        if self.candidate_flags:
            lines.append("candidates=" + ", ".join(str(item.get("preview") or "") for item in self.candidate_flags[:6]))
        if self.open_leads:
            lines.append("open_leads=" + "; ".join(self.open_leads[:8]))
        return "\n".join(lines)[:2000]


# ---------------------------------------------------------------------------
# Finding aggregation / dedup
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FindingGroup:
    dedup_key: str
    kind: str
    canonical_finding_id: str
    member_finding_ids: tuple[str, ...] = ()
    verified: bool = False
    probe: dict[str, Any] = field(default_factory=dict)
    expected_marker: str = ""
    evidence_hashes: tuple[str, ...] = ()
    occurrences: int = 1
    priority: float = 0.0
    attempts: int = 0
    stalled: bool = False
    title: str = ""
    summary: str = ""

    def to_prompt_dict(self) -> dict[str, Any]:
        return {
            "dedup_key": self.dedup_key,
            "kind": self.kind,
            "canonical_finding_id": self.canonical_finding_id,
            "verified": self.verified,
            "occurrences": self.occurrences,
            "priority": round(self.priority, 2),
            "attempts": self.attempts,
            "stalled": self.stalled,
            "title": self.title[:160],
            "summary": self.summary[:200],
            "expected_marker": self.expected_marker[:80],
        }


class FindingAggregator:
    """Generic semantic dedup/aggregation/priority for FINDING nodes (plan section 4.2)."""

    def __init__(self, store: Any, exploration: Any, config: FlagPlannerConfig | None = None) -> None:
        self.store = store
        self.exploration = exploration
        self.config = config or FlagPlannerConfig()
        self.policy = ExploitChainPolicy(self.config)

    # ------------------------------------------------------------------ keys
    def kind_for(self, node: Any) -> str:
        payload = dict(getattr(node, "payload", {}) or {})
        probe = _probe_of(node)
        marker = str(payload.get("expected_substring") or payload.get("captured_flag") or "")
        text = " ".join(
            [
                str(getattr(node, "title", "") or ""),
                str(getattr(node, "summary", "") or ""),
                str(payload.get("vuln_type") or ""),
                str(payload.get("severity") or ""),
                marker,
                _probe_endpoint(probe),
            ]
        )
        for kind, pattern in _SIGNALS:
            if pattern.search(text):
                return kind
        return ExploitKind.SURFACE_DISCOVERY

    def dedup_key(self, node: Any, kind: str | None = None) -> str:
        payload = dict(getattr(node, "payload", {}) or {})
        kind = kind or self.kind_for(node)
        probe = _probe_of(node)
        marker = str(payload.get("expected_substring") or payload.get("captured_flag") or "")
        base = "|".join(
            [
                kind,
                _probe_endpoint(probe),
                ",".join(_probe_param_names(probe)),
                _norm_marker(marker),
            ]
        )
        if not probe and not marker:
            title = re.sub(r"[^a-z0-9]+", " ", str(getattr(node, "title", "") or "").lower()).strip()
            base = "|".join([kind, title[:80]])
        return _short_key(base, 16)

    # -------------------------------------------------------------- aggregate
    def _action_attempts(self, task_id: str) -> list[dict[str, Any]]:
        try:
            rows = self.store.fetchall(
                "SELECT tool_name, target, port, params_json, status FROM actions "
                "WHERE task_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 200",
                (task_id,),
            )
        except Exception:
            return []
        out: list[dict[str, Any]] = []
        for row in rows:
            out.append(
                {
                    "tool_name": str(row.get("tool_name") or ""),
                    "target": str(row.get("target") or ""),
                    "port": row.get("port"),
                    "params": _parse_json(row.get("params_json"), {}),
                    "status": str(row.get("status") or ""),
                }
            )
        return out

    @staticmethod
    def _count_attempts(group_probe: dict[str, Any], actions: Sequence[dict[str, Any]]) -> int:
        endpoint = _probe_endpoint(group_probe)
        probe_tool = str(group_probe.get("tool_name") or "")
        probe_target = str(group_probe.get("target") or "")
        count = 0
        for action in actions:
            if probe_tool and action["tool_name"] != probe_tool and action["tool_name"] != "http_probe":
                continue
            if probe_target and action["target"] and str(action["target"]) != probe_target:
                continue
            params = action.get("params") or {}
            blob = json.dumps(params, ensure_ascii=False)
            path = str(params.get("path") or params.get("url") or params.get("rel_path") or "")
            if endpoint and endpoint.split(" ", 1)[-1] and endpoint.split(" ", 1)[-1] in blob:
                count += 1
            elif path and path.split("?", 1)[0] in blob:
                count += 1
        return count

    def aggregate(self, task_id: str) -> list[FindingGroup]:
        try:
            nodes = self.exploration.list_nodes(task_id, ExplorationNodeType.FINDING)
        except Exception:
            return []
        actions = self._action_attempts(task_id)
        groups: dict[str, dict[str, Any]] = {}
        for node in nodes:
            status_value = getattr(getattr(node, "status", None), "value", str(getattr(node, "status", "")))
            if status_value in (NodeStatus.CANCELLED.value, NodeStatus.COMPRESSED.value):
                continue
            kind = self.kind_for(node)
            key = self.dedup_key(node, kind)
            entry = groups.setdefault(
                key,
                {"kind": kind, "nodes": [], "probe": {}, "marker": "", "hashes": []},
            )
            entry["nodes"].append(node)
            probe = _probe_of(node)
            if probe and not entry["probe"]:
                entry["probe"] = dict(probe)
            payload = dict(getattr(node, "payload", {}) or {})
            if not entry["marker"]:
                entry["marker"] = str(payload.get("expected_substring") or payload.get("captured_flag") or "")
            evidence = getattr(node, "evidence", None)
            if evidence is not None and not entry["hashes"]:
                entry["hashes"] = list(getattr(evidence, "evidence_hashes", []) or [])
        result: list[FindingGroup] = []
        for key, entry in groups.items():
            nodes = entry["nodes"]
            verified_nodes = [
                node
                for node in nodes
                if getattr(getattr(node, "status", None), "value", str(getattr(node, "status", "")))
                == NodeStatus.VERIFIED.value
            ]
            ordered = verified_nodes + [node for node in nodes if node not in verified_nodes]
            ordered.sort(key=lambda node: str(getattr(node, "created_at", "") or getattr(node, "node_id", "")))
            canonical = ordered[0]
            attempts = self._count_attempts(entry["probe"], actions)
            priority = self._priority(
                kind=entry["kind"],
                verified=bool(verified_nodes),
                has_probe=bool(entry["probe"]),
                occurrences=len(nodes),
                attempts=attempts,
            )
            result.append(
                FindingGroup(
                    dedup_key=key,
                    kind=entry["kind"],
                    canonical_finding_id=str(getattr(canonical, "node_id", "")),
                    member_finding_ids=tuple(str(getattr(node, "node_id", "")) for node in nodes),
                    verified=bool(verified_nodes),
                    probe=dict(entry["probe"]),
                    expected_marker=str(entry["marker"]),
                    evidence_hashes=tuple(entry["hashes"][:6]),
                    occurrences=len(nodes),
                    priority=priority,
                    attempts=attempts,
                    stalled=attempts >= 3,
                    title=str(getattr(canonical, "title", "") or ""),
                    summary=str(getattr(canonical, "summary", "") or ""),
                )
            )
        result.sort(key=lambda group: (-group.priority, group.canonical_finding_id))
        return result

    @staticmethod
    def _priority(*, kind: str, verified: bool, has_probe: bool, occurrences: int, attempts: int) -> float:
        score = 60.0 * _KIND_YIELD.get(kind, 0.3)
        score += 20.0 if verified else 0.0
        score += 10.0 if has_probe else 0.0
        score -= 5.0 * max(0, occurrences - 1)
        score -= 15.0 if attempts >= 3 else 5.0 * attempts
        return round(max(0.0, min(100.0, score)), 2)

    # --------------------------------------------------------------- observe
    def observe_new(self, task_id: str, finding_ids: Iterable[str], actor: str = "worker") -> dict[str, int]:
        """Persist dedup metadata and merge/cancel duplicate findings (idempotent)."""
        summary = {"new": 0, "merged": 0, "cancelled": 0}
        known: dict[str, str] = {}
        try:
            all_nodes = self.exploration.list_nodes(task_id, ExplorationNodeType.FINDING)
        except Exception:
            all_nodes = []
        for node in all_nodes:
            payload = dict(getattr(node, "payload", {}) or {})
            if payload.get("dedup_key"):
                known[str(payload["dedup_key"])] = str(getattr(node, "node_id", ""))
                continue
            status_value = getattr(getattr(node, "status", None), "value", str(getattr(node, "status", "")))
            if status_value == NodeStatus.CANCELLED.value:
                continue
            kind = self.kind_for(node)
            known.setdefault(self.dedup_key(node, kind), str(getattr(node, "node_id", "")))
        for finding_id in finding_ids:
            node = self.exploration.get_node(str(finding_id))
            if node is None:
                continue
            status_value = getattr(getattr(node, "status", None), "value", str(getattr(node, "status", "")))
            if status_value == NodeStatus.CANCELLED.value:
                continue
            kind = self.kind_for(node)
            key = self.dedup_key(node, kind)
            canonical_id = known.get(key)
            payload = {
                "dedup_key": key,
                "exploit_kind": kind,
                "exploit_hint": self.policy.hint_for_kind(kind),
                "aggregated": True,
            }
            try:
                if canonical_id and canonical_id != str(finding_id):
                    self.exploration.link_edge(task_id, str(finding_id), canonical_id, "duplicate_of")
                    cancelled = False
                    if status_value == NodeStatus.CANDIDATE.value:
                        try:
                            self.exploration.update_status(
                                str(finding_id),
                                NodeStatus.CANCELLED,
                                actor=f"{actor}:finding_aggregator",
                                extra_payload={**payload, "merged_into": canonical_id},
                            )
                            cancelled = True
                        except Exception:
                            cancelled = False
                    elif status_value != NodeStatus.VERIFIED.value:
                        self.exploration.update_status(
                            str(finding_id),
                            getattr(node, "status", NodeStatus.CANDIDATE),
                            actor=f"{actor}:finding_aggregator",
                            extra_payload={**payload, "merged_into": canonical_id},
                        )
                    summary["merged"] += 1
                    if cancelled:
                        summary["cancelled"] += 1
                    try:
                        self.store.record_audit(
                            task_id=task_id,
                            actor=f"{actor}:finding_aggregator",
                            event_type="finding_duplicate_merged",
                            payload={
                                "duplicate_finding_id": str(finding_id),
                                "canonical_finding_id": canonical_id,
                                "dedup_key": key,
                                "kind": kind,
                                "cancelled": cancelled,
                            },
                        )
                    except Exception:
                        pass
                else:
                    known.setdefault(key, str(finding_id))
                    # Only the verifier may (re)write a VERIFIED finding; metadata-only update uses
                    # a verifier-prefixed actor with the unchanged status.
                    update_actor = (
                        f"verifier_{actor}:finding_aggregator"
                        if status_value == NodeStatus.VERIFIED.value
                        else f"{actor}:finding_aggregator"
                    )
                    self.exploration.update_status(
                        str(finding_id),
                        getattr(node, "status", NodeStatus.CANDIDATE),
                        actor=update_actor,
                        extra_payload=payload,
                    )
                    summary["new"] += 1
            except Exception:  # pragma: no cover - dedup must never break a worker
                continue
        return summary


# ---------------------------------------------------------------------------
# Generic exploit-chain policy
# ---------------------------------------------------------------------------


class ExploitChainPolicy:
    """Findings -> generic exploit-chain proposals. No challenge-specific payloads."""

    def __init__(self, config: FlagPlannerConfig | None = None) -> None:
        self.config = config or FlagPlannerConfig()

    # -------------------------------------------------------------- classify
    def classify(self, node: Any) -> str:
        payload = dict(getattr(node, "payload", {}) or {})
        probe = _probe_of(node)
        marker = str(payload.get("expected_substring") or payload.get("captured_flag") or "")
        text = " ".join(
            [
                str(getattr(node, "title", "") or ""),
                str(getattr(node, "summary", "") or ""),
                str(payload.get("vuln_type") or ""),
                marker,
                _probe_endpoint(probe),
            ]
        )
        for kind, pattern in _SIGNALS:
            if pattern.search(text):
                return kind
        return ExploitKind.SURFACE_DISCOVERY

    def hint_for(self, node: Any) -> str:
        return self.hint_for_kind(self.classify(node))

    @staticmethod
    def hint_for_kind(kind: str) -> str:
        hints = {
            ExploitKind.FILE_READ: "Reuse the observed file-read probe, substitute generic flag paths, and scan output.",
            ExploitKind.SQLI: "Test generic auth-bypass/dump techniques on the observed injection point.",
            ExploitKind.DB_ARTIFACT: "Fetch the artifact, list tables, and query flag-like columns.",
            ExploitKind.ARCHIVE: "Fetch and unpack the archive, then scan extracted text and nested DBs.",
            ExploitKind.LEAKED_CREDENTIAL: "Replay the captured secret against protected endpoints.",
            ExploitKind.PASSWORD_HASH: "Crack the captured hash offline and reuse the plaintext.",
            ExploitKind.UPLOAD: "Upload a task-sourced payload and invoke the resulting file.",
            ExploitKind.IDOR: "Enumerate neighbouring object ids through the observed endpoint.",
            ExploitKind.AUTH_BYPASS: "Use disclosed/default credentials or a generic bypass ladder.",
            ExploitKind.SURFACE_DISCOVERY: "Deep-verify discovered surface and description paths.",
        }
        return hints.get(kind, hints[ExploitKind.SURFACE_DISCOVERY])

    # ----------------------------------------------------------- plan chains
    def plan(self, group: FindingGroup, state: ExploitState, ledger: FlagLedger | None = None) -> ExploitChain | None:
        target, port = self._target_of(group.probe, state)
        if not target and group.kind != ExploitKind.PASSWORD_HASH:
            return None
        if group.kind == ExploitKind.FILE_READ:
            steps = self._file_read_steps(group, state, target, port)
        elif group.kind == ExploitKind.SQLI:
            steps = self._sqli_steps(group, state, target, port)
        elif group.kind == ExploitKind.DB_ARTIFACT:
            steps = self._db_steps(group, state, target, port)
        elif group.kind == ExploitKind.ARCHIVE:
            steps = self._archive_steps(group, state, target, port)
        elif group.kind == ExploitKind.LEAKED_CREDENTIAL:
            steps = self._credential_steps(group, state, target, port)
        elif group.kind == ExploitKind.PASSWORD_HASH:
            steps = self._hash_steps(group, state)
        elif group.kind == ExploitKind.UPLOAD:
            steps = self._upload_steps(group, state, target, port)
        elif group.kind == ExploitKind.IDOR:
            steps = self._idor_steps(group, state, target, port)
        elif group.kind == ExploitKind.AUTH_BYPASS:
            steps = self._auth_steps(group, state, target, port)
        else:
            return None
        steps = [(idx, step) for idx, step in enumerate(steps)]
        steps = [(idx, action) for idx, action in steps][: self.config.max_actions_per_track]
        if not steps:
            return None
        track_key = f"{group.kind}:{_short_key(group.dedup_key + ':' + group.canonical_finding_id)}"
        return ExploitChain(
            track_key=track_key,
            kind=group.kind,
            source_finding_id=group.canonical_finding_id,
            steps=tuple(
                ExploitAction(
                    tool_name=action.tool_name,
                    target=action.target,
                    params=action.params,
                    port=action.port,
                    rationale=action.rationale,
                    expected_signal=action.expected_signal,
                    priority=action.priority,
                    step=index,
                )
                for index, action in steps
            ),
            title=f"Exploit chain ({group.kind}): {group.title[:100]}",
            priority=group.priority,
            source_dedup_key=group.dedup_key,
        )

    def select_chains(
        self,
        groups: Sequence[FindingGroup],
        state: ExploitState,
        ledger: FlagLedger | None = None,
        k: int | None = None,
    ) -> list[ExploitChain]:
        limit = max(1, int(k or self.config.max_chain_tracks_per_round))
        selected: list[ExploitChain] = []
        used_kinds: set[str] = set()
        for group in groups:
            if len(selected) >= limit:
                break
            if group.kind in used_kinds:
                continue
            if group.attempts >= 2 or group.stalled:
                continue
            chain = self.plan(group, state, ledger)
            if chain is None:
                continue
            selected.append(chain)
            used_kinds.add(chain.kind)
        return selected

    def deterministic_chain(
        self,
        groups: Sequence[FindingGroup],
        state: ExploitState,
        ledger: FlagLedger | None = None,
        store: Any = None,
        task_id: str = "",
    ) -> ExploitChain | None:
        selected = self.select_chains(groups, state, ledger, k=1)
        if selected:
            return selected[0]
        if store is not None and task_id:
            leads = self.artifact_leads(store, task_id, state)
            if leads:
                return leads[0]
        return None

    # --------------------------------------------------------- artifact leads
    def artifact_leads(self, store: Any, task_id: str, state: ExploitState) -> list[ExploitChain]:
        """Derive artifact fetch/extract/query chains from observed successful actions."""
        try:
            rows = store.fetchall(
                "SELECT tool_name, target, port, params_json, status FROM actions "
                "WHERE task_id = ? AND status = 'succeeded' ORDER BY created_at DESC, rowid DESC LIMIT 40",
                (task_id,),
            )
        except Exception:
            return []
        seen_paths: set[str] = set()
        leads: list[ExploitChain] = []
        for row in rows:
            params = _parse_json(row.get("params_json"), {})
            if not isinstance(params, dict):
                continue
            path = str(params.get("path") or params.get("url") or params.get("rel_path") or "")
            if not path:
                continue
            normalized_path = path.split("?", 1)[0]
            if normalized_path in seen_paths:
                continue
            target = str(row.get("target") or "") or state.target
            port = row.get("port") if row.get("port") is not None else state.port
            if _ARCHIVE_EXT_RE.search(normalized_path):
                seen_paths.add(normalized_path)
                fetch = self._fetch_action(target, port, path, params, expected_signal="artifact", priority=1)
                extract = ExploitAction(
                    tool_name="archive_extract",
                    target="workspace://local",
                    params={"source": {"rel_path": "work/artifacts/"}},
                    port=None,
                    rationale="Unpack the fetched archive and scan extracted text for flags.",
                    expected_signal="flag_regex",
                    priority=2,
                )
                leads.append(
                    ExploitChain(
                        track_key=f"{ExploitKind.ARCHIVE}:{_short_key(path)}",
                        kind=ExploitKind.ARCHIVE,
                        source_finding_id="",
                        steps=(fetch, extract),
                        title=f"Exploit chain (archive): observed artifact {normalized_path[:100]}",
                        priority=75.0,
                    )
                )
            elif _DB_EXT_RE.search(normalized_path):
                seen_paths.add(normalized_path)
                fetch = self._fetch_action(target, port, path, params, expected_signal="artifact", priority=1)
                tables = ExploitAction(
                    tool_name="sqlite_query",
                    target="workspace://local",
                    params={"source": {"rel_path": "work/artifacts/"}, "operation": "tables"},
                    port=None,
                    rationale="List SQLite tables from the fetched database artifact.",
                    expected_signal="db_rows",
                    priority=2,
                )
                leads.append(
                    ExploitChain(
                        track_key=f"{ExploitKind.DB_ARTIFACT}:{_short_key(path)}",
                        kind=ExploitKind.DB_ARTIFACT,
                        source_finding_id="",
                        steps=(fetch, tables),
                        title=f"Exploit chain (db): observed artifact {normalized_path[:100]}",
                        priority=80.0,
                    )
                )
            if len(leads) >= 2:
                break
        return leads

    # ------------------------------------------------------ surface discovery
    def surface_discovery_chain(self, task: dict[str, Any], state: ExploitState) -> ExploitChain:
        target, port = state.target, state.port
        if not target:
            scope = task.get("scope")
            hosts = list(getattr(scope, "allowed_hosts", []) or [])
            domains = list(getattr(scope, "allowed_domains", []) or [])
            ports = list(getattr(scope, "allowed_ports", []) or [])
            target = (hosts or domains or ["127.0.0.1"])[0]
            port = ports[0] if ports else 80
        paths: list[str] = []
        for path in list(state.description_paths) + [str(item.get("path") or "") for item in state.endpoints]:
            if path and path.startswith("/") and path not in paths:
                paths.append(path)
        for generic in ("/", "/robots.txt"):
            if generic not in paths:
                paths.append(generic)
        paths = paths[:4] or ["/"]
        steps = tuple(
            ExploitAction(
                tool_name="http_probe",
                target=str(target),
                port=int(port) if port is not None else None,
                params={"method": "GET", "path": path},
                rationale=f"Bounded deep verification of observed/description path {path}.",
                expected_signal="new_endpoint",
                priority=5,
                step=index,
            )
            for index, path in enumerate(paths)
        )
        return ExploitChain(
            track_key=f"{ExploitKind.SURFACE_DISCOVERY}:{_short_key(str(target))}",
            kind=ExploitKind.SURFACE_DISCOVERY,
            source_finding_id="",
            steps=steps,
            title="Exploit chain (surface_discovery): bounded deep verification",
            priority=20.0,
        )

    # ----------------------------------------------------------- step builders
    @staticmethod
    def _target_of(probe: dict[str, Any], state: ExploitState) -> tuple[str, int | None]:
        target = str(probe.get("target") or "") or state.target
        port = probe.get("port") if probe.get("port") is not None else state.port
        try:
            port = int(port) if port is not None else None
        except (TypeError, ValueError):
            port = None
        return target, port

    def _candidate_paths(self, state: ExploitState) -> list[str]:
        paths: list[str] = []
        for path in list(state.description_paths) + list(GENERIC_FLAG_PATH_CANDIDATES):
            if path and path not in paths:
                paths.append(path)
        return paths[: max(1, self.config.max_candidate_flag_paths)]

    @staticmethod
    def _with_path_value(probe: dict[str, Any], value: str) -> dict[str, Any]:
        """Substitute a file value into the observed probe while preserving its endpoint path."""
        params = _probe_params(probe)
        params.setdefault("method", "GET")
        replaced = False
        for container_key in ("query", "form"):
            container = params.get(container_key)
            if isinstance(container, dict):
                for key in list(container.keys()):
                    if str(key).lower() in FILE_VALUE_PARAM_KEYS:
                        container[key] = value
                        replaced = True
        if not replaced:
            for key in list(params.keys()):
                if key in ("method", "headers", "cookies", "path", "url"):
                    continue
                if str(key).lower() in FILE_VALUE_PARAM_KEYS and isinstance(params[key], str):
                    params[key] = value
                    replaced = True
        if not replaced:
            query = dict(params.get("query") or {})
            query.setdefault("file", value)
            params["query"] = query
        return params

    def _file_probe_action(self, probe: dict[str, Any], target: str, port: int | None, state: ExploitState) -> ExploitAction:
        path_value = self._candidate_paths(state)[0] if self._candidate_paths(state) else "/flag.txt"
        tool = str(probe.get("tool_name") or "http_probe")
        if tool not in ("http_probe",):
            tool = "http_probe"
        return ExploitAction(
            tool_name=tool,
            target=target,
            port=port,
            params=self._with_path_value(probe, path_value),
            rationale="Reuse the observed file-read probe with a generic flag-file candidate.",
            expected_signal="flag_regex",
            priority=1,
        )

    def _file_read_steps(
        self, group: FindingGroup, state: ExploitState, target: str, port: int | None
    ) -> list[ExploitAction]:
        probe = group.probe or {}
        steps: list[ExploitAction] = []
        candidates = self._candidate_paths(state)
        for value in candidates:
            params = self._with_path_value(probe, value)
            steps.append(
                ExploitAction(
                    tool_name="http_probe",
                    target=target,
                    port=port,
                    params=params,
                    rationale=f"Read generic flag-file candidate '{value}' through the observed file-read endpoint.",
                    expected_signal="flag_regex",
                    priority=1,
                )
            )
        # One traversal ladder step for the primary candidate.
        if candidates:
            traversal = "../" * 4 + candidates[0].lstrip("/")
            steps.append(
                ExploitAction(
                    tool_name="http_probe",
                    target=target,
                    port=port,
                    params=self._with_path_value(probe, traversal),
                    rationale="Try a bounded relative-traversal variant of the primary flag candidate.",
                    expected_signal="flag_regex",
                    priority=2,
                )
            )
        return steps

    def _sqli_steps(
        self, group: FindingGroup, state: ExploitState, target: str, port: int | None
    ) -> list[ExploitAction]:
        probe = group.probe or {}
        base = _probe_params(probe)
        steps: list[ExploitAction] = []
        for technique in SQLI_AUTH_TECHNIQUES:
            params = dict(base)
            params.setdefault("method", "POST" if params.get("form") else "GET")
            replaced = False
            for container_key in ("form", "query", "json"):
                container = params.get(container_key)
                if isinstance(container, dict):
                    for key in list(container.keys()):
                        if key not in ("password",):
                            container[key] = technique
                            replaced = True
            if not replaced:
                query = dict(params.get("query") or {})
                query.setdefault("q", technique)
                params["query"] = query
            steps.append(
                ExploitAction(
                    tool_name="http_probe",
                    target=target,
                    port=port,
                    params=params,
                    rationale="Test a generic SQL injection auth-bypass technique on the observed injection point.",
                    expected_signal="auth",
                    priority=1,
                )
            )
        steps.append(
            ExploitAction(
                tool_name="http_probe",
                target=target,
                port=port,
                params={
                    **(base if isinstance(base, dict) else {}),
                    "method": str((base or {}).get("method") or "GET"),
                    "query": {**dict((base or {}).get("query") or {}), "q": "sqlite_master"},
                },
                rationale="Attempt generic metadata/table disclosure through the observed injection point.",
                expected_signal="db_rows",
                priority=2,
            )
        )
        return steps

    def _fetch_action(
        self,
        target: str,
        port: int | None,
        path: str,
        params: dict[str, Any],
        *,
        expected_signal: str,
        priority: int,
    ) -> ExploitAction:
        fetch_params: dict[str, Any] = {"auto_triage": True}
        if path.startswith("http://") or path.startswith("https://"):
            fetch_params["url"] = path
        else:
            fetch_params["path"] = path
            if isinstance(params.get("query"), dict):
                fetch_params["query"] = dict(params["query"])
            if isinstance(params.get("headers"), dict):
                fetch_params["headers"] = dict(params["headers"])
            if isinstance(params.get("cookies"), dict):
                fetch_params["cookies"] = dict(params["cookies"])
        if isinstance(params.get("source_evidence_hashes"), list):
            fetch_params["source_evidence_hashes"] = list(params["source_evidence_hashes"])[:4]
        return ExploitAction(
            tool_name="artifact_fetch",
            target=target,
            port=port,
            params=fetch_params,
            rationale="Fetch the observed artifact as raw bytes with deterministic auto-triage.",
            expected_signal=expected_signal,
            priority=priority,
        )

    def _db_steps(
        self, group: FindingGroup, state: ExploitState, target: str, port: int | None
    ) -> list[ExploitAction]:
        probe = group.probe or {}
        params = _probe_params(probe)
        path = str(params.get("path") or params.get("url") or "")
        fetch = self._fetch_action(target, port, path, params, expected_signal="artifact", priority=1)
        tables = ExploitAction(
            tool_name="sqlite_query",
            target="workspace://local",
            port=None,
            params={"source": {"rel_path": "work/artifacts/"}, "operation": "tables"},
            rationale="List tables in the fetched SQLite artifact.",
            expected_signal="db_rows",
            priority=2,
        )
        schema = ExploitAction(
            tool_name="sqlite_query",
            target="workspace://local",
            port=None,
            params={"source": {"rel_path": "work/artifacts/"}, "operation": "schema"},
            rationale="Inspect SQLite schema for flag/secret/user columns.",
            expected_signal="db_rows",
            priority=3,
        )
        return [fetch, tables, schema]

    def _archive_steps(
        self, group: FindingGroup, state: ExploitState, target: str, port: int | None
    ) -> list[ExploitAction]:
        probe = group.probe or {}
        params = _probe_params(probe)
        path = str(params.get("path") or params.get("url") or "")
        fetch = self._fetch_action(target, port, path, params, expected_signal="artifact", priority=1)
        extract = ExploitAction(
            tool_name="archive_extract",
            target="workspace://local",
            port=None,
            params={"source": {"rel_path": "work/artifacts/"}},
            rationale="Unpack the fetched archive under the task workspace.",
            expected_signal="flag_regex",
            priority=2,
        )
        return [fetch, extract]

    def _credential_steps(
        self, group: FindingGroup, state: ExploitState, target: str, port: int | None
    ) -> list[ExploitAction]:
        blob = " ".join([group.title, group.summary, group.expected_marker])
        matches = [match.group(1) for match in _SECRET_RE.finditer(blob)]
        if not matches:
            for credential in state.credentials:
                value = str(credential.get("value") or "")
                if value:
                    matches.append(value)
        matches = list(dict.fromkeys(matches))
        if not matches:
            return []
        secret = matches[0]
        probe = group.probe or {}
        params = _probe_params(probe)
        probe_spec = {
            "method": str(params.get("method") or "GET"),
            "path": str(params.get("path") or "/"),
        }
        return [
            ExploitAction(
                tool_name="credential_reuse",
                target=target,
                port=port,
                params={
                    "credential": {"kind": "header", "name": "X-API-Key", "value": secret},
                    "source_evidence_hashes": list(group.evidence_hashes)[:4],
                    "probes": [probe_spec],
                    "max_attempts": self.config.max_credential_probes,
                },
                rationale="Replay the captured secret against the observed protected endpoint.",
                expected_signal="flag_regex",
                priority=1,
            )
        ]

    def _hash_steps(self, group: FindingGroup, state: ExploitState) -> list[ExploitAction]:
        blob = " ".join([group.title, group.summary, group.expected_marker])
        hashes = list(dict.fromkeys(match.group(0) for match in _HASH_RE.finditer(blob)))
        if not hashes and group.expected_marker:
            hashes = [group.expected_marker]
        if not hashes:
            return []
        crack = ExploitAction(
            tool_name="hash_crack",
            target="workspace://local",
            port=None,
            params={"hashes": hashes[:4], "max_seconds": 10},
            rationale="Offline bounded cracking of the captured password hash.",
            expected_signal="credential",
            priority=1,
        )
        login = ExploitAction(
            tool_name="http_probe",
            target=state.target,
            port=state.port,
            params={"method": "POST", "path": "/login", "form": {"username": "", "password": ""}},
            rationale="Reuse the cracked credential on the observed login endpoint.",
            expected_signal="auth",
            priority=2,
        )
        return [crack, login]

    def _upload_steps(
        self, group: FindingGroup, state: ExploitState, target: str, port: int | None
    ) -> list[ExploitAction]:
        probe = group.probe or {}
        params = _probe_params(probe)
        upload_path = str(params.get("path") or "/")
        invocation = {
            "method": "GET",
            "path": str(params.get("invoke_path") or upload_path),
        }
        return [
            ExploitAction(
                tool_name="upload_exec",
                target=target,
                port=port,
                params={
                    "payload": {"kind": "inline", "filename": "probe.txt", "content": "probe"},
                    "upload": {
                        "path": upload_path,
                        "method": "POST",
                        "field": "file",
                        "filename": "probe.txt",
                    },
                    "invoke": [invocation],
                },
                rationale="Upload a benign task-sourced marker and invoke the resulting stored file.",
                expected_signal="new_endpoint",
                priority=1,
            )
        ]

    def _idor_steps(
        self, group: FindingGroup, state: ExploitState, target: str, port: int | None
    ) -> list[ExploitAction]:
        probe = group.probe or {}
        params = _probe_params(probe)
        blob = json.dumps(params, ensure_ascii=False)
        match = _IDOR_INT_RE.search(blob)
        base_id = int(match.group(2)) if match else 1
        ids = list(range(max(0, base_id - 2), base_id + self.config.max_idor_ids + 1))
        steps: list[ExploitAction] = []
        for value in ids[: self.config.max_idor_ids]:
            next_params = json.loads(blob)
            replaced = False
            for container_key in ("query", "form", "json"):
                container = next_params.get(container_key)
                if isinstance(container, dict):
                    for key in list(container.keys()):
                        if str(key).lower() in ID_PARAM_KEYS or str(key).lower() == "id":
                            container[key] = value
                            replaced = True
            if not replaced:
                query = dict(next_params.get("query") or {})
                query.setdefault("id", value)
                next_params["query"] = query
            next_params.setdefault("method", "GET")
            steps.append(
                ExploitAction(
                    tool_name="http_probe",
                    target=target,
                    port=port,
                    params=next_params,
                    rationale=f"Enumerate in-scope object id {value} through the observed endpoint.",
                    expected_signal="flag_regex",
                    priority=1,
                )
            )
        return steps

    def _auth_steps(
        self, group: FindingGroup, state: ExploitState, target: str, port: int | None
    ) -> list[ExploitAction]:
        probe = group.probe or {}
        params = _probe_params(probe)
        params.setdefault("method", "GET")
        return [
            ExploitAction(
                tool_name="http_probe",
                target=target,
                port=port,
                params=params,
                rationale="Replay the observed authentication-bypass request against the target.",
                expected_signal="auth",
                priority=1,
            )
        ]


# ---------------------------------------------------------------------------
# Exploit state builder (task-scoped handoff without session dependency)
# ---------------------------------------------------------------------------


class ExploitStateBuilder:
    @classmethod
    def build(
        cls,
        store: Any,
        exploration: Any,
        evidence_store: Any,
        ledger: FlagLedger,
        task_id: str,
        task: dict[str, Any] | None = None,
        config: FlagPlannerConfig | None = None,
    ) -> ExploitState:
        config = config or FlagPlannerConfig()
        state = ExploitState(task_id=task_id)
        if task is None:
            try:
                task = None
            except Exception:
                task = None
        scope = (task or {}).get("scope")
        hosts = list(getattr(scope, "allowed_hosts", []) or [])
        domains = list(getattr(scope, "allowed_domains", []) or [])
        ports = list(getattr(scope, "allowed_ports", []) or [])
        state.target = (hosts or domains or [""])[0]
        state.port = ports[0] if ports else None
        raw_goal = str((task or {}).get("raw_goal") or "")
        description = str((task or {}).get("name") or "")
        for text in (raw_goal, description):
            for match in _PATH_TOKEN_RE.finditer(text):
                path = match.group(1)
                if path not in state.description_paths:
                    state.description_paths.append(path)
        try:
            actions = store.fetchall(
                "SELECT tool_name, target, port, params_json, status FROM actions "
                "WHERE task_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 60",
                (task_id,),
            )
        except Exception:
            actions = []
        seen_endpoints: set[str] = set()
        for row in actions:
            params = _parse_json(row.get("params_json"), {})
            if not isinstance(params, dict):
                continue
            path = str(params.get("path") or params.get("url") or params.get("rel_path") or "")
            endpoint = " ".join(
                [
                    str(row.get("tool_name") or ""),
                    str(params.get("method") or "GET"),
                    path.split("?", 1)[0],
                ]
            )
            if path and endpoint not in seen_endpoints:
                seen_endpoints.add(endpoint)
                state.endpoints.append(
                    {
                        "path": path.split("?", 1)[0],
                        "method": str(params.get("method") or "GET"),
                        "status": str(row.get("status") or ""),
                        "target": str(row.get("target") or ""),
                    }
                )
            normalized_path = path.split("?", 1)[0]
            if _ARCHIVE_EXT_RE.search(normalized_path) or _DB_EXT_RE.search(normalized_path):
                state.artifacts.append(
                    {
                        "path": normalized_path,
                        "url": path if path.startswith("http") else "",
                        "type": "archive" if _ARCHIVE_EXT_RE.search(normalized_path) else "database",
                    }
                )
            fingerprint = _short_key(
                "|".join(
                    [
                        str(row.get("tool_name") or ""),
                        str(row.get("target") or ""),
                        str(params.get("method") or ""),
                        path.split("?", 1)[0],
                        ",".join(sorted(str(key) for key in params.keys())),
                    ]
                ),
                16,
            )
            if fingerprint not in state.tried_actions:
                state.tried_actions.append(fingerprint)
        try:
            findings = exploration.list_nodes(task_id, ExplorationNodeType.FINDING)
        except Exception:
            findings = []
        for finding in findings:
            status_value = getattr(getattr(finding, "status", None), "value", str(getattr(finding, "status", "")))
            payload = dict(getattr(finding, "payload", {}) or {})
            marker = str(payload.get("expected_substring") or payload.get("captured_flag") or "")
            text = " ".join([str(getattr(finding, "title", "") or ""), str(getattr(finding, "summary", "") or ""), marker])
            for match in _SECRET_RE.finditer(text):
                value = match.group(1)
                if any(credential.get("sha256") == _sha256_text(value) for credential in state.credentials):
                    continue
                credential_name = re.split(r"[:=]", match.group(0), maxsplit=1)[0].strip()[:40]
                state.credentials.append(
                    {
                        "kind": "secret",
                        "name": credential_name,
                        "preview": flag_preview(value),
                        "sha256": _sha256_text(value),
                        "value": value,
                        "evidence_hash": (list(group_hashes) or [""])[0]
                        if (group_hashes := list(getattr(getattr(finding, "evidence", None), "evidence_hashes", []) or []))
                        else "",
                    }
                )
            if status_value == NodeStatus.VERIFIED.value:
                state.open_leads.append(str(getattr(finding, "title", "") or "")[:140])
        state.candidate_flags = [
            {"sha256": candidate.flag_sha256, "preview": candidate.preview, "finding_id": candidate.finding_id}
            for candidate in ledger.candidates
        ]
        state.tried_actions = state.tried_actions[:40]
        state.open_leads = list(dict.fromkeys(state.open_leads))[:20]
        return state


# ---------------------------------------------------------------------------
# Track planner
# ---------------------------------------------------------------------------


class TrackPlanner:
    """Reconciles `[chain:*]` planner todos with finding-group progress."""

    CHAIN_PREFIX = "[chain:"

    def __init__(self, store: Any, exploration: Any) -> None:
        self.store = store
        self.exploration = exploration

    @staticmethod
    def is_chain_title(title: str) -> bool:
        return str(title or "").strip().startswith("[chain:")

    def open_tracks(self, task_id: str) -> list[dict[str, Any]]:
        rows = self.store.fetchall(
            "SELECT todo_id, title, description, intent_template_json, status, dispatched_intent_id "
            "FROM planner_todos WHERE task_id = ? AND title LIKE '[chain:%' "
            "AND status IN ('pending', 'dispatched') ORDER BY created_at ASC",
            (task_id,),
        )
        tracks: list[dict[str, Any]] = []
        for row in rows:
            template = _parse_json(row.get("intent_template_json"), {})
            track = template.get("exploit_track") if isinstance(template, dict) else None
            tracks.append(
                {
                    "todo_id": str(row.get("todo_id") or ""),
                    "title": str(row.get("title") or ""),
                    "description": str(row.get("description") or ""),
                    "status": str(row.get("status") or ""),
                    "dispatched_intent_id": str(row.get("dispatched_intent_id") or ""),
                    "intent_template": template,
                    "track": track if isinstance(track, dict) else {},
                }
            )
        return tracks

    def reconcile(self, task_id: str, groups: Sequence[FindingGroup] | None = None) -> list[dict[str, Any]]:
        groups = list(groups or [])
        by_key = {group.dedup_key: group for group in groups}
        tracks = self.open_tracks(task_id)
        for track in tracks:
            info = dict(track.get("track") or {})
            track_key = str(info.get("track_key") or "")
            group = by_key.get(str(info.get("source_dedup_key") or ""))
            attempts = int(info.get("attempts") or 0)
            if group is not None:
                attempts = max(attempts, group.attempts)
            track["attempts"] = attempts
            track["stalled"] = attempts >= 3
            track["kind"] = str(info.get("kind") or "")
            track["track_key"] = track_key
        return tracks

    def track_count(self, task_id: str) -> int:
        return len(self.open_tracks(task_id))


# ---------------------------------------------------------------------------
# Objective gate + driver finalizer
# ---------------------------------------------------------------------------


class FlagObjectiveGate:
    """Completion gate consumed by the budget-owned `Orchestrator.objective_gate` hook.

    Contract (plan 01, option (a)): returns `(True, "")` when the objective is satisfied,
    otherwise `(False, reason)` with the base reason. The orchestrator appends
    `;rounds_exhausted`/`;no_progress` from its own counters; this gate never emits them.
    """

    def __init__(
        self,
        store: Any,
        control: Any,
        exploration: Any,
        budget_manager: Any = None,
        evidence_store: Any = None,
        config: FlagPlannerConfig | None = None,
    ) -> None:
        self.store = store
        self.control = control
        self.exploration = exploration
        self.budget_manager = budget_manager
        self.evidence_store = evidence_store
        self.config = config or FlagPlannerConfig()
        self._last_snapshot: dict[str, tuple[int, int, int]] = {}

    def ledger(self, task_id: str) -> FlagLedger:
        return FlagLedger.load(
            self.store,
            self.control,
            self.exploration,
            task_id,
            evidence_store=self.evidence_store,
            config=self.config,
        )

    def _record_snapshot(self, task_id: str, ledger: FlagLedger) -> None:
        signature = (ledger.required, ledger.accepted_count, ledger.pending_candidates)
        if self._last_snapshot.get(task_id) == signature:
            return
        self._last_snapshot[task_id] = signature
        try:
            self.store.record_audit(
                task_id=task_id,
                actor="flag_objective_gate",
                event_type="flag_objective_gate_snapshot",
                payload=ledger.to_prompt_dict(),
            )
        except Exception:
            pass

    def evaluate(self, task_id: str) -> tuple[bool, str]:
        if not self.config.enable_flag_gate:
            return True, ""
        try:
            ledger = self.ledger(task_id)
        except Exception:
            # Never block legacy tasks when the ledger cannot be derived.
            return True, ""
        self._record_snapshot(task_id, ledger)
        if ledger.is_ctf and ledger.satisfied:
            return True, ""
        # Budget exhaustion must pause even non-flag tasks (budget stream contract I5).
        budget_ok = True
        budget_reason = ""
        if self.budget_manager is not None:
            try:
                budget_ok, budget_reason = self.budget_manager.can_continue(task_id)
            except Exception:
                budget_ok, budget_reason = True, ""
        if not budget_ok:
            return False, budget_reason or "budget_exhausted_unknown"
        if not ledger.is_ctf:
            return True, ""
        try:
            task = self.control.get_task(task_id)
        except Exception:
            task = None
        if not has_explicit_flag_objective(task):
            # Local CTF workspace task: harness/verifier owns completion (legacy behavior).
            return True, ""
        if ledger.open_slots == 0:
            return (
                False,
                f"flag_objective_incomplete;pending_submission;remaining={ledger.remaining}/{ledger.required}",
            )
        return False, f"flag_objective_incomplete;remaining={ledger.remaining}/{ledger.required}"

    def snapshot(self, task_id: str) -> FlagLedger | None:
        try:
            ledger = self.ledger(task_id)
        except Exception:
            return None
        self._record_snapshot(task_id, ledger)
        return ledger


def finalize_task_flag_status(
    store: Any,
    control: Any,
    exploration: Any,
    task_id: str,
    evidence_store: Any = None,
) -> str:
    """Driver finalizer (plan-04/`task-9` call site, 4-arg form).

    `COMPLETED flag_objective_satisfied` when the ledger is satisfied; otherwise `PAUSED`
    with a flag-gap reason. Idempotent; every actual status change is audited once.
    """
    if not task_id:
        return ""
    try:
        ledger = FlagLedger.load(store, control, exploration, task_id, evidence_store=evidence_store)
        task = control.get_task(task_id)
    except Exception:
        return ""
    if task is None or not ledger.is_ctf:
        return str((task or {}).get("status") or "")
    if not has_explicit_flag_objective(task):
        # Local CTF workspace task: completion is owned by the CTF harness/verifier.
        return str(task.get("status") or "")
    previous_status = str(task.get("status") or "")
    previous_reason = str(task.get("stop_reason") or "")
    if ledger.satisfied:
        target_status = TaskStatus.COMPLETED.value
        reason = "flag_objective_satisfied"
    else:
        target_status = TaskStatus.PAUSED.value
        if ledger.open_slots == 0:
            reason = f"flag_objective_incomplete;pending_submission;remaining={ledger.remaining}/{ledger.required}"
        else:
            reason = f"flag_objective_incomplete;remaining={ledger.remaining}/{ledger.required}"
    if previous_status == target_status and previous_reason == reason:
        return target_status
    try:
        control.set_task_status(
            task_id,
            TaskStatus(target_status),
            reason=reason,
            actor="flag_policy_finalizer",
        )
        store.record_audit(
            task_id=task_id,
            actor="flag_policy_finalizer",
            event_type="flag_objective_finalized",
            payload={
                "status": target_status,
                "reason": reason,
                "previous_status": previous_status,
                "ledger": ledger.to_prompt_dict(),
            },
        )
    except Exception:
        return previous_status
    return target_status
