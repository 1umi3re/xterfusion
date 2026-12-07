"""Core domain models, enums, and deterministic validation rules for XterFusion."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
import re
from typing import Any
import uuid


DEFAULT_CTF_FLAG_REGEX = (
    r"(?i)\b(?:[a-z0-9_]{0,16}(?:flag|ctf)[a-z0-9_]{0,8}"
    r"|htb|sekai|hkcert\d*|xterfusion|dasctf|sctf|picoctf|corctf|uiuctf|dice|lactf|actf)"
    r"\{[^\r\n\{\}]{1,180}\}"
)


def compile_flag_regex(pattern: str | None = None) -> re.Pattern[str]:
    """Compile a task-specific Flag regex with safe fallback to the universal CTF pattern."""
    raw = (pattern or "").strip() or DEFAULT_CTF_FLAG_REGEX
    try:
        return re.compile(raw)
    except re.error:
        return re.compile(DEFAULT_CTF_FLAG_REGEX)


class TaskMode(str, Enum):
    PENTEST = "pentest"
    REDTEAM = "redteam"
    CTF = "ctf"


class CtfCategory(str, Enum):
    AUTO = "auto"
    WEB = "web"
    PWN = "pwn"
    REVERSE = "reverse"
    CRYPTO = "crypto"
    FORENSICS = "forensics"
    MISC = "misc"
    HYBRID = "hybrid"


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    """Generate a prefixed unique identifier."""
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


class AssetType(str, Enum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    CIDR = "cidr"
    PORT = "port"
    SERVICE = "service"
    ENDPOINT = "endpoint"
    REPOSITORY = "repository"
    INTERNAL_HOST = "internal_host"
    CREDENTIAL_TARGET = "credential_target"
    BINARY_SAMPLE = "binary_sample"
    NETWORK_ZONE = "network_zone"
    PIVOT_NODE = "pivot_node"
    DB_INSTANCE = "db_instance"
    K8S_CLUSTER = "k8s_cluster"
    IDENTITY_PRINCIPAL = "identity_principal"
    CHALLENGE_FILE = "challenge_file"
    BINARY_SYMBOL = "binary_symbol"
    CRYPTO_PARAM = "crypto_param"
    PCAP_CAPTURE = "pcap_capture"
    TCP_ENDPOINT = "tcp_endpoint"


class AssetOrigin(str, Enum):
    EXTERNAL_IMPORT = "external_import"
    INTERNAL_DISCOVERY = "internal_discovery"
    USER_SEED = "user_seed"


class EvidenceStrength(str, Enum):
    DIRECT_OBSERVATION = "direct_observation"
    TOOL_REPORT = "tool_report"
    MODEL_INFERENCE = "model_inference"
    EXTERNAL_SYSTEM = "external_system"


class ExplorationNodeType(str, Enum):
    GOAL = "goal"
    INTENT = "intent"
    FACT = "fact"
    FINDING = "finding"
    SUMMARY = "summary"


class NodeStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    CANDIDATE = "candidate"
    VERIFIED = "verified"
    REJECTED = "rejected"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    EXCLUDED = "excluded"
    DISPROVED = "disproved"
    COMPRESSED = "compressed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ActionStatus(str, Enum):
    PROPOSED = "proposed"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    DENIED = "denied"
    EXECUTING = "executing"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    UNKNOWN = "unknown"
    CANCELLED = "cancelled"


class ApprovalDecision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    ASK = "ask"


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    TIMED_OUT = "timed_out"


class TaskStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    STOPPING = "stopping"
    STOPPED = "stopped"
    UNKNOWN_REMOTE = "unknown_remote"
    COMPLETED = "completed"
    FAILED = "failed"


class ModelTier(str, Enum):
    FAST = "fast"
    STANDARD = "standard"
    STRONG = "strong"


class CollabErrorClass(str, Enum):
    NONE = "none"
    RETRYABLE = "retryable"
    NON_RETRYABLE = "non_retryable"
    UNKNOWN_RESULT = "unknown_result"


class TodoStatus(str, Enum):
    PENDING = "pending"
    DISPATCHED = "dispatched"
    DONE = "done"
    BLOCKED = "blocked"
    SKIPPED = "skipped"
    FAILED = "failed"


class ValidationError(ValueError):
    """Raised when a domain invariant or mandatory evidence requirement is violated."""


@dataclass
class ScopePolicy:
    """Explicit authorization scope and forbidden boundaries (never expandable by agents)."""

    allowed_cidrs: list[str] = field(default_factory=list)
    allowed_hosts: list[str] = field(default_factory=list)
    allowed_domains: list[str] = field(default_factory=list)
    allowed_ports: list[int] = field(default_factory=list)
    allowed_port_ranges: list[str] = field(default_factory=list)
    forbidden_targets: list[str] = field(default_factory=list)
    forbidden_ports: list[int] = field(default_factory=list)
    stop_on_unknown_asset: bool = True
    notes: str = ""
    allow_local_workspace: bool = False
    allow_cidr_targets: bool = False
    allow_passive_osint: bool = False
    max_targets_per_action: int = 256
    flag_regex: str = DEFAULT_CTF_FLAG_REGEX

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScopePolicy":
        return cls(
            allowed_cidrs=list(data.get("allowed_cidrs", [])),
            allowed_hosts=list(data.get("allowed_hosts", [])),
            allowed_domains=list(data.get("allowed_domains", [])),
            allowed_ports=[int(p) for p in data.get("allowed_ports", [])],
            allowed_port_ranges=[str(r) for r in data.get("allowed_port_ranges", [])],
            forbidden_targets=list(data.get("forbidden_targets", [])),
            forbidden_ports=[int(p) for p in data.get("forbidden_ports", [])],
            stop_on_unknown_asset=bool(data.get("stop_on_unknown_asset", True)),
            notes=str(data.get("notes", "")),
            allow_local_workspace=bool(data.get("allow_local_workspace", False)),
            allow_cidr_targets=bool(data.get("allow_cidr_targets", False)),
            allow_passive_osint=bool(data.get("allow_passive_osint", False)),
            max_targets_per_action=max(1, int(data.get("max_targets_per_action", 256) or 256)),
            flag_regex=str(data.get("flag_regex") or DEFAULT_CTF_FLAG_REGEX),
        )


@dataclass
class EvidenceMeta:
    """Mandatory evidence metadata on every Fact and Finding (§4.3)."""

    source: str
    strength: EvidenceStrength
    confidence: float
    invalidation_conditions: str
    evidence_hashes: list[str] = field(default_factory=list)
    exclusion_basis: str = ""

    def validate(self, require_exclusion_basis: bool = False) -> None:
        if not self.source or not self.source.strip():
            raise ValidationError("Evidence source is mandatory.")
        if not isinstance(self.strength, EvidenceStrength):
            raise ValidationError(f"Invalid evidence strength: {self.strength}")
        if not (0.0 <= float(self.confidence) <= 1.0):
            raise ValidationError(f"Confidence must be in [0.0, 1.0], got {self.confidence}")
        if not self.invalidation_conditions or not self.invalidation_conditions.strip():
            raise ValidationError("Invalidation conditions are mandatory.")
        if require_exclusion_basis:
            if not self.exclusion_basis or not self.exclusion_basis.strip():
                raise ValidationError(
                    "Excluded or disproved conclusions MUST provide an explicit exclusion_basis."
                )
            if float(self.confidence) <= 0.0:
                raise ValidationError(
                    "Excluded or disproved conclusions MUST provide confidence > 0.0."
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "strength": self.strength.value,
            "confidence": float(self.confidence),
            "invalidation_conditions": self.invalidation_conditions,
            "evidence_hashes": list(self.evidence_hashes),
            "exclusion_basis": self.exclusion_basis,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EvidenceMeta":
        return cls(
            source=str(data.get("source", "")),
            strength=EvidenceStrength(data["strength"]),
            confidence=float(data.get("confidence", 0.0)),
            invalidation_conditions=str(data.get("invalidation_conditions", "")),
            evidence_hashes=list(data.get("evidence_hashes", [])),
            exclusion_basis=str(data.get("exclusion_basis", "")),
        )


@dataclass
class AssetObservation:
    """Raw observation submitted by an agent or external mapping platform (iEASM)."""

    asset_type: AssetType
    value: str
    origin: AssetOrigin
    parent_type: AssetType | None = None
    parent_value: str | None = None
    owner: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)
    source_ref: str = ""
    scope_tag: str = ""


@dataclass
class AssetRecord:
    """Canonical asset stored in the unified Asset Graph."""

    asset_id: str
    asset_type: AssetType
    canonical_key: str
    display_value: str
    origins: list[str]
    owner: str
    attributes: dict[str, Any]
    version: int
    created_at: str
    updated_at: str


@dataclass
class ExplorationNode:
    """Node inside a task-scoped Exploration Graph."""

    node_id: str
    task_id: str
    node_type: ExplorationNodeType
    title: str
    summary: str
    status: NodeStatus
    payload: dict[str, Any]
    evidence: EvidenceMeta | None
    created_by: str
    access_count: int
    last_accessed_at: str
    created_at: str
    updated_at: str


@dataclass
class ActionProposal:
    """Structured tool action request submitted to the Tool Broker (§4.5)."""

    task_id: str
    intent_id: str
    worker_id: str
    tool_name: str
    target: str
    params: dict[str, Any]
    rationale: str
    estimated_impact: str
    idempotency_key: str
    port: int | None = None
    is_idempotent: bool = True
    scope_policy: ScopePolicy | None = None
    timeout_sec: float = 10.0
    expected_observation: str = ""
    cleanup_plan: str = ""

    def validate(self) -> None:
        if not self.task_id or not self.intent_id or not self.worker_id:
            raise ValidationError("ActionProposal requires task_id, intent_id, and worker_id.")
        if not self.tool_name or not self.target:
            raise ValidationError("ActionProposal requires tool_name and target.")
        if not self.rationale or not self.rationale.strip():
            raise ValidationError("ActionProposal requires a non-empty rationale.")
        if not self.estimated_impact or not self.estimated_impact.strip():
            raise ValidationError("ActionProposal requires estimated_impact.")
        if not self.idempotency_key or not self.idempotency_key.strip():
            raise ValidationError("ActionProposal requires idempotency_key.")


@dataclass
class ActionResult:
    """Outcome of a brokered action execution."""

    action_id: str
    status: ActionStatus
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    evidence_hash: str = ""
    approval_id: str = ""
    reason: str = ""
    node_audit: dict[str, Any] = field(default_factory=dict)
    duration_ms: int = 0
    replayed_from_cache: bool = False


@dataclass
class VerificationOutcome:
    """Result from the Independent Verifier (§4.3)."""

    finding_id: str
    verdict: NodeStatus  # VERIFIED | REJECTED | INSUFFICIENT_EVIDENCE
    reason: str
    verifier_session_id: str
    evidence_hashes: list[str] = field(default_factory=list)
    missing_evidence: list[str] = field(default_factory=list)
    repro_action_id: str = ""


@dataclass
class CollabTaskRequest:
    """Unified collaboration protocol request (§5.1, §5.8)."""

    task_id: str
    system_name: str
    operation: str
    payload: dict[str, Any]
    scope_policy: ScopePolicy
    idempotency_key: str
    parent_scope: ScopePolicy
    requested_by: str = "orchestrator"


@dataclass
class CollabTaskResult:
    """Unified collaboration protocol response (§5.1, §5.8)."""

    job_id: str
    system_name: str
    remote_job_id: str
    status: str
    result: dict[str, Any]
    error_class: CollabErrorClass = CollabErrorClass.NONE
    error_message: str = ""
    cost_usd: float = 0.0
    duration_ms: int = 0
    truth_owner: str = ""
    reconciled: bool = True
