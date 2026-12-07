"""TSecBench platform API client, VPN preflight, and durable connector settings.

This module talks to the *live* TSecBench platform described in
``tsecbench-instruction.md`` (``/openapi/v1/challenges/*``).  The local
12-template pilot adapter remains in :mod:`xterfusion.benchmarks.tsecbench`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
import random
import re
import socket
import threading
import ssl
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

from xterfusion.models import utc_now_iso


DEFAULT_VPN_HEALTH_URL = "http://10.0.100.58"
TSECBENCH_CONFIG_ID = "default_tsecbench"
TSECBENCH_FLAG_REGEX = r"(?i)(?:flag|ctf|tsec|tsecbench)\{[^\r\n\}]{1,200}\}"
SUBMIT_POLICIES = ("verified", "evidence", "all")
HINT_POLICIES = ("none", "once_on_stall")

TSecBenchTransport = Callable[
    [str, str, dict[str, str], bytes | None, float],
    tuple[int, Any],
]


def mask_secret(raw: str) -> str:
    """Return a safe preview for a token/flag; never expose the full value."""
    text = (raw or "").strip()
    if not text:
        return ""
    if len(text) > 12:
        return f"{text[:6]}...{text[-4:]}"
    if len(text) > 4:
        return f"{text[:2]}...{text[-2:]}"
    return "***"


def flag_preview(raw: str) -> str:
    """Benchmark reports store only a short, non-reconstructable flag preview."""
    text = (raw or "").strip()
    if not text:
        return ""
    if len(text) > 24:
        return f"{text[:10]}...{text[-6:]}"
    return mask_secret(text)


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _clamp_int(value: Any, minimum: int, maximum: int, default: int) -> int:
    parsed = _safe_int(value, default)
    return max(minimum, min(maximum, parsed))


def _clamp_float(value: Any, minimum: float, maximum: float, default: float) -> float:
    parsed = _safe_float(value, default)
    return max(minimum, min(maximum, parsed))


def _env_value(*names: str) -> str:
    for name in names:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return ""


def _env_bool(*names: str) -> bool | None:
    raw = _env_value(*names).lower()
    if not raw:
        return None
    return raw in ("1", "true", "yes", "on", "enabled")


def _normalized_flag_regex(raw: str) -> str:
    text = (raw or "").strip() or TSECBENCH_FLAG_REGEX
    try:
        re.compile(text)
    except re.error:
        return TSECBENCH_FLAG_REGEX
    return text


def _decode_json(raw: str) -> Any:
    text = (raw or "").strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"raw": text[:800]}


def default_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
    *,
    verify_tls: bool = True,
) -> tuple[int, Any]:
    """Direct HTTP transport (ambient proxy bypassed) for platform/VPN endpoints."""
    context = ssl.create_default_context()
    if not verify_tls:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context),
    )
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8", errors="replace")
            return int(response.status), _decode_json(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        exc.close()
        return int(exc.code), _decode_json(raw)


class TSecBenchError(RuntimeError):
    """Base class for all TSecBench platform/business errors."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 0,
        code: str = "",
        detail: Any = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = int(status_code or 0)
        self.code = str(code or "")
        self.message = str(message or "")
        self.detail = detail if detail is not None else {}
        self.retryable = bool(retryable)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code,
            "code": self.code,
            "message": self.message,
            "detail": self.detail,
            "retryable": self.retryable,
        }


class TSecBenchAuthError(TSecBenchError):
    """BENCHMARK_TOKEN missing/invalid or benchmark task does not exist."""


class TSecBenchNotFoundError(TSecBenchError):
    """unique_code is not part of the current benchmark task."""


class TSecBenchStateError(TSecBenchError):
    """Benchmark task ended, or the challenge/container is in a conflicting state."""


class TSecBenchTaskEndedError(TSecBenchAuthError):
    """The platform benchmark task is ended/finished/stale.

    Every operation (list/start/close/hint/submit) may return the same
    ``invalid_state`` message.  This is a *run-level*, recoverable condition:
    the driver must pause (never treat it as one bad challenge, never abort
    silently, never retry forever).

    Subclasses :class:`TSecBenchAuthError` so legacy callers that catch
    ``TSecBenchAuthError`` keep failing closed.
    """

    def __init__(
        self,
        message: str,
        *,
        operation: str = "",
        stale_task_id: str = "",
        **kwargs: Any,
    ) -> None:
        super().__init__(message, **kwargs)
        self.operation = str(operation or "")
        self.stale_task_id = str(stale_task_id or "")


class TSecBenchChallengeFinishedError(TSecBenchStateError):
    """A single challenge/container is already finished/closed; skip + reconcile."""

    def __init__(self, message: str, *, operation: str = "", unique_code: str = "", **kwargs: Any) -> None:
        super().__init__(message, **kwargs)
        self.operation = str(operation or "")
        self.unique_code = str(unique_code or "")


class TSecBenchActiveLimitError(TSecBenchStateError):
    """Concurrent-container / resource limit; reconcile a slot, retry at most once."""

    def __init__(self, message: str, *, operation: str = "", unique_code: str = "", **kwargs: Any) -> None:
        super().__init__(message, **kwargs)
        self.operation = str(operation or "")
        self.unique_code = str(unique_code or "")


class TSecBenchTransportError(TSecBenchError):
    """Network/VPN caused failure (connect/timeout/EOF/RemoteDisconnected)."""

    def __init__(self, message: str, *, operation: str = "", **kwargs: Any) -> None:
        kwargs.setdefault("retryable", True)
        super().__init__(message, **kwargs)
        self.operation = str(operation or "")


class TSecBenchDuplicateError(TSecBenchError):
    """The same flag index was already submitted correctly (idempotent platform guard)."""


class TSecBenchResourceUnavailableError(TSecBenchError):
    """Target range resource did not answer; retryable after backoff."""


class TSecBenchValidationError(TSecBenchError):
    """Framework-level 422 validation error (for example flag length)."""


class TSecBenchServerError(TSecBenchError):
    """Unexpected platform 5xx."""


class TSecBenchProtocolError(TSecBenchError):
    """The platform returned a 2xx payload with an unexpected shape."""


class TSecBenchVpnPreflightError(RuntimeError):
    """VPN health check failed; no platform mutation may follow."""

    def __init__(self, message: str, *, detail: Any = None) -> None:
        super().__init__(message)
        self.message = str(message)
        self.detail = detail if detail is not None else {}

    def to_dict(self) -> dict[str, Any]:
        return {"code": "vpn_preflight_failed", "message": self.message, "detail": self.detail}


_TASK_ENDED_RE = re.compile(
    r"(?:task|任务)[^\n]{0,80}(?:already\s+finished|already\s+ended|already\s+closed|"
    r"already\s+expired|not\s+exist|ended|finished|expired|"
    r"已(?:完成|结束|关闭|过期)|不存在)",
    re.IGNORECASE,
)
_TASK_ENDED_RE_EN = re.compile(
    r"(?:benchmark\s+)?task[^\n]{0,80}(?:already\s+)?(?:finished|ended|expired|closed)",
    re.IGNORECASE,
)
_CHALLENGE_FINISHED_RE = re.compile(
    r"(?:challenge|container|题目|靶场)[^\n]{0,80}"
    r"(?:already\s+(?:finished|solved|closed|completed)|已(?:完成|结束|关闭|通关))",
    re.IGNORECASE,
)
_ACTIVE_LIMIT_MARKERS = (
    "limit", "active", "capacity", "上限", "最多", "并发", "resource",
)


def _looks_like_active_limit(message: str) -> bool:
    text = (message or "").lower()
    return any(marker in text for marker in _ACTIVE_LIMIT_MARKERS)


def _stale_task_id(message: str) -> str:
    match = re.search(r"(task_[A-Za-z0-9_]+)", message or "")
    return match.group(1) if match else ""


def classify_invalid_state(message: str, *, operation: str, unique_code: str = "") -> str:
    """Return ``task_ended|challenge_finished|active_limit|unknown``.

    Deterministic precedence (plan 04 §3.2):
    1. task-ended message patterns are checked FIRST and **regardless of
       operation** (a ``list`` failure carrying "task ... already finished" is
       the exact a-11 benchmark-task death, never a per-challenge state);
    2. challenge/container already-finished patterns only for non-list
       operations (``list`` has no challenge context in the message);
    3. active-limit markers;
    4. otherwise ``unknown`` (caller raises generic ``TSecBenchStateError``).
    """
    text = message or ""
    if _TASK_ENDED_RE.search(text) or _TASK_ENDED_RE_EN.search(text):
        return "task_ended"
    if operation != "list" and _CHALLENGE_FINISHED_RE.search(text):
        return "challenge_finished"
    if _looks_like_active_limit(text):
        return "active_limit"
    return "unknown"


def _error_from_response(
    status_code: int,
    payload: Any,
    *,
    operation: str = "",
    unique_code: str = "",
) -> TSecBenchError:
    detail = payload
    code = ""
    message = ""
    if isinstance(payload, dict):
        code = str(payload.get("code") or "").strip()
        message = str(payload.get("message") or "").strip()
        raw_detail = payload.get("detail")
        if raw_detail is not None:
            detail = raw_detail
        if not message and raw_detail is not None:
            if isinstance(raw_detail, list):
                message = "; ".join(
                    str(item.get("msg", item)) if isinstance(item, dict) else str(item)
                    for item in raw_detail[:5]
                )
            else:
                message = str(raw_detail)
    if not message:
        message = f"TSecBench platform returned HTTP {status_code}."
    if not code:
        code = {
            404: "not_found",
            409: "conflict",
            422: "validation_error",
            500: "internal_error",
            503: "resource_unavailable",
        }.get(status_code, f"http_{status_code}")

    kwargs = {"status_code": status_code, "code": code, "detail": detail}
    # Structured code wins (no message guessing).
    if code == "task_not_found":
        return TSecBenchTaskEndedError(
            message, operation=operation, stale_task_id=_stale_task_id(message), **kwargs
        )
    if code == "challenge_not_found":
        return TSecBenchNotFoundError(message, **kwargs)
    if code == "duplicate":
        return TSecBenchDuplicateError(message, **kwargs)
    if code == "invalid_state":
        kind = classify_invalid_state(message, operation=operation, unique_code=unique_code)
        if kind == "task_ended":
            return TSecBenchTaskEndedError(
                message,
                operation=operation,
                stale_task_id=_stale_task_id(message),
                **kwargs,
            )
        if kind == "challenge_finished":
            return TSecBenchChallengeFinishedError(
                message, operation=operation, unique_code=unique_code, **kwargs
            )
        if kind == "active_limit":
            return TSecBenchActiveLimitError(
                message, operation=operation, unique_code=unique_code, **kwargs
            )
        return TSecBenchStateError(message, **kwargs)
    if code == "resource_unavailable" or status_code == 503:
        return TSecBenchResourceUnavailableError(message, retryable=True, **kwargs)
    if status_code == 422:
        return TSecBenchValidationError(message, **kwargs)
    if status_code == 500:
        return TSecBenchServerError(message, retryable=True, **kwargs)
    return TSecBenchError(message, retryable=status_code >= 500, **kwargs)


@dataclass
class TSecBenchChallenge:
    unique_code: str
    description: str = ""
    difficulty: str = ""
    level: int = 0
    total_score: int = 0
    flag_count: int = 0
    correct_flag_count: int = 0
    is_completed: bool = False
    container_status: str = "stopped"
    container_addr: list[str] = field(default_factory=list)
    awarded_score: int = 0

    @classmethod
    def from_api(cls, data: dict[str, Any]) -> "TSecBenchChallenge":
        raw_addr = data.get("container_addr") or []
        if isinstance(raw_addr, str):
            raw_addr = [raw_addr]
        if not isinstance(raw_addr, list):
            raw_addr = []
        addresses = [
            str(item).strip()
            for item in raw_addr
            if str(item).strip()
        ]
        return cls(
            unique_code=str(data.get("unique_code") or "").strip(),
            description=str(data.get("description") or ""),
            difficulty=str(data.get("difficulty") or ""),
            level=_safe_int(data.get("level"), 0),
            total_score=_safe_int(data.get("total_score"), 0),
            flag_count=_safe_int(data.get("flag_count"), 0),
            correct_flag_count=_safe_int(data.get("correct_flag_count"), 0),
            is_completed=bool(data.get("is_completed")),
            container_status=str(data.get("container_status") or "stopped"),
            container_addr=addresses,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def remaining_flags(self) -> int:
        return max(0, self.flag_count - self.correct_flag_count)


@dataclass
class TSecBenchStartResult:
    unique_code: str
    container_addr: list[str] = field(default_factory=list)
    attempts: int = 1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TSecBenchHintResult:
    unique_code: str
    hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TSecBenchSubmitResult:
    correct: bool
    awarded: int = 0
    cumulative_score: int = 0
    correct_flag_count: int = 0
    total_flag_count: int = 0
    matched_flag_index: int | None = None

    @classmethod
    def from_api(cls, data: dict[str, Any]) -> "TSecBenchSubmitResult":
        matched = data.get("matched_flag_index")
        return cls(
            correct=bool(data.get("correct")),
            awarded=_safe_int(data.get("awarded"), 0),
            cumulative_score=_safe_int(data.get("cumulative_score"), 0),
            correct_flag_count=_safe_int(data.get("correct_flag_count"), 0),
            total_flag_count=_safe_int(data.get("total_flag_count"), 0),
            matched_flag_index=_safe_int(matched, 0) if matched is not None else None,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TSecBenchCloseResult:
    unique_code: str
    closed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TSecBenchSettings:
    base_url: str = ""
    benchmark_token: str = ""
    vpn_health_url: str = DEFAULT_VPN_HEALTH_URL
    enabled: bool = False
    flag_regex: str = TSECBENCH_FLAG_REGEX
    default_harness: str = "native"
    max_rounds: int = 4
    max_runtime_sec: int = 1800
    request_timeout_sec: float = 20.0
    max_retries: int = 4
    max_active_containers: int = 3
    submit_policy: str = "verified"
    hint_policy: str = "none"
    max_submissions_per_challenge: int = 6
    cooldown_sec: float = 2.0
    auto_close: bool = True
    reconcile_orphans: bool = True
    verify_tls: bool = True
    token_source: str = "none"

    @property
    def platform_scope(self) -> str:
        material = f"{self.base_url.strip()}|{self.benchmark_token.strip()}"
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]

    @property
    def configured(self) -> bool:
        return bool(self.base_url.strip() and self.benchmark_token.strip())

    @property
    def token_masked(self) -> str:
        return mask_secret(self.benchmark_token)

    def to_dict(self, include_secret: bool = False) -> dict[str, Any]:
        data = {
            "base_url": self.base_url,
            "vpn_health_url": self.vpn_health_url,
            "enabled": bool(self.enabled and self.configured),
            "flag_regex": self.flag_regex,
            "default_harness": self.default_harness,
            "max_rounds": self.max_rounds,
            "max_runtime_sec": self.max_runtime_sec,
            "request_timeout_sec": self.request_timeout_sec,
            "max_retries": self.max_retries,
            "max_active_containers": self.max_active_containers,
            "submit_policy": self.submit_policy,
            "hint_policy": self.hint_policy,
            "max_submissions_per_challenge": self.max_submissions_per_challenge,
            "cooldown_sec": self.cooldown_sec,
            "auto_close": self.auto_close,
            "reconcile_orphans": self.reconcile_orphans,
            "verify_tls": self.verify_tls,
            "token_masked": self.token_masked,
            "has_token": bool(self.benchmark_token.strip()),
            "token_source": self.token_source,
            "platform_scope": self.platform_scope,
            "configured": self.configured,
        }
        if include_secret:
            data["benchmark_token"] = self.benchmark_token
        return data


class TSecBenchSettingsService:
    """Durable connector settings with env/CLI override resolution and token masking."""

    def __init__(self, store) -> None:
        self.store = store
        self._ensure_default()

    def _ensure_default(self) -> None:
        row = self.store.fetchone(
            "SELECT config_id FROM tsecbench_configs WHERE config_id = ?",
            (TSECBENCH_CONFIG_ID,),
        )
        if row is not None:
            return
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO tsecbench_configs
                (config_id, base_url, benchmark_token, vpn_health_url, enabled, flag_regex,
                 default_harness, max_rounds, max_runtime_sec, request_timeout_sec,
                 max_retries, max_active_containers, submit_policy, hint_policy,
                 max_submissions_per_challenge, cooldown_sec, auto_close,
                 reconcile_orphans, updated_at)
                VALUES (?, '', '', ?, 0, ?, 'native', 4, 1800, 20.0, 4, 3,
                        'verified', 'none', 6, 2.0, 1, 1, ?)
                """,
                (
                    TSECBENCH_CONFIG_ID,
                    DEFAULT_VPN_HEALTH_URL,
                    TSECBENCH_FLAG_REGEX,
                    utc_now_iso(),
                ),
            )

    def _row(self) -> dict[str, Any]:
        self._ensure_default()
        row = self.store.fetchone(
            "SELECT * FROM tsecbench_configs WHERE config_id = ?",
            (TSECBENCH_CONFIG_ID,),
        )
        return dict(row or {})

    def settings(self, include_secret: bool = True) -> TSecBenchSettings:
        # The token is always loaded internally so that platform_scope, masking and
        # token_source stay accurate; output layers decide whether to expose it.
        row = self._row()
        token = str(row.get("benchmark_token") or "")
        return TSecBenchSettings(
            base_url=str(row.get("base_url") or "").strip(),
            benchmark_token=token,
            vpn_health_url=str(row.get("vpn_health_url") or DEFAULT_VPN_HEALTH_URL),
            enabled=bool(row.get("enabled")),
            flag_regex=_normalized_flag_regex(str(row.get("flag_regex") or "")),
            default_harness=str(row.get("default_harness") or "native"),
            max_rounds=_clamp_int(row.get("max_rounds"), 1, 20, 4),
            max_runtime_sec=_clamp_int(row.get("max_runtime_sec"), 60, 86400, 1800),
            request_timeout_sec=_clamp_float(row.get("request_timeout_sec"), 1.0, 300.0, 20.0),
            max_retries=_clamp_int(row.get("max_retries"), 0, 10, 4),
            max_active_containers=_clamp_int(row.get("max_active_containers"), 1, 3, 3),
            submit_policy=(
                str(row.get("submit_policy") or "verified")
                if str(row.get("submit_policy") or "verified") in SUBMIT_POLICIES
                else "verified"
            ),
            hint_policy=(
                str(row.get("hint_policy") or "none")
                if str(row.get("hint_policy") or "none") in HINT_POLICIES
                else "none"
            ),
            max_submissions_per_challenge=_clamp_int(
                row.get("max_submissions_per_challenge"), 1, 50, 6
            ),
            cooldown_sec=_clamp_float(row.get("cooldown_sec"), 0.0, 300.0, 2.0),
            auto_close=bool(row.get("auto_close", 1)),
            reconcile_orphans=bool(row.get("reconcile_orphans", 1)),
            token_source="db" if token else "none",
        )

    def get(self, include_secret: bool = False) -> dict[str, Any]:
        return self.settings(include_secret=True).to_dict(include_secret=include_secret)

    def resolve(self, overrides: dict[str, Any] | None = None) -> TSecBenchSettings:
        overrides = dict(overrides or {})
        row = self._row()
        env_base = _env_value("BENCHMARK_BASE_URL", "TSECBENCH_BASE_URL")
        env_token = _env_value("BENCHMARK_TOKEN", "TSECBENCH_TOKEN")
        env_vpn = _env_value("TSECBENCH_VPN_HEALTH_URL")
        env_enabled = _env_bool("TSECBENCH_ENABLED")
        env_flag_regex = _env_value("TSECBENCH_FLAG_REGEX")
        insecure = _env_bool("TSECBENCH_INSECURE_TLS")

        override_base = str(overrides.get("base_url") or "").strip()
        override_token = str(
            overrides.get("benchmark_token") or overrides.get("token") or ""
        ).strip()
        base_url = (
            override_base
            or env_base
            or str(row.get("base_url") or "").strip()
        ).rstrip("/")
        token = override_token or env_token or str(row.get("benchmark_token") or "").strip()
        if override_token:
            token_source = "cli"
        elif env_token:
            token_source = "env"
        elif str(row.get("benchmark_token") or "").strip():
            token_source = "db"
        else:
            token_source = "none"

        vpn_url = (
            str(overrides.get("vpn_health_url") or "").strip()
            or env_vpn
            or str(row.get("vpn_health_url") or "").strip()
            or DEFAULT_VPN_HEALTH_URL
        )
        configured = bool(base_url and token)
        if "enabled" in overrides:
            enabled = bool(overrides.get("enabled")) and configured
        elif env_enabled is not None:
            enabled = env_enabled and configured
        elif override_token or env_token:
            enabled = configured
        else:
            enabled = bool(row.get("enabled")) and configured

        flag_regex = _normalized_flag_regex(
            str(overrides.get("flag_regex") or "").strip()
            or env_flag_regex
            or str(row.get("flag_regex") or "").strip()
        )
        verify_tls = bool(overrides.get("verify_tls", True))
        if "verify_tls" not in overrides and insecure is not None:
            verify_tls = not insecure

        return TSecBenchSettings(
            base_url=base_url,
            benchmark_token=token,
            vpn_health_url=vpn_url,
            enabled=enabled,
            flag_regex=flag_regex,
            default_harness=str(
                overrides.get("harness")
                or row.get("default_harness")
                or "native"
            ),
            max_rounds=_clamp_int(
                overrides.get("max_rounds", row.get("max_rounds")), 1, 20, 4
            ),
            max_runtime_sec=_clamp_int(
                overrides.get("max_runtime_sec", row.get("max_runtime_sec")),
                60,
                86400,
                1800,
            ),
            request_timeout_sec=_clamp_float(
                overrides.get("request_timeout_sec", row.get("request_timeout_sec")),
                1.0,
                300.0,
                20.0,
            ),
            max_retries=_clamp_int(
                overrides.get("max_retries", row.get("max_retries")), 0, 10, 4
            ),
            max_active_containers=_clamp_int(
                overrides.get("max_active_containers", row.get("max_active_containers")),
                1,
                3,
                3,
            ),
            submit_policy=(
                str(overrides.get("submit_policy") or row.get("submit_policy") or "verified")
                if str(overrides.get("submit_policy") or row.get("submit_policy") or "verified")
                in SUBMIT_POLICIES
                else "verified"
            ),
            hint_policy=(
                str(overrides.get("hint_policy") or row.get("hint_policy") or "none")
                if str(overrides.get("hint_policy") or row.get("hint_policy") or "none")
                in HINT_POLICIES
                else "none"
            ),
            max_submissions_per_challenge=_clamp_int(
                overrides.get(
                    "max_submissions_per_challenge",
                    row.get("max_submissions_per_challenge"),
                ),
                1,
                50,
                6,
            ),
            cooldown_sec=_clamp_float(
                overrides.get("cooldown_sec", row.get("cooldown_sec")), 0.0, 300.0, 2.0
            ),
            auto_close=bool(overrides.get("auto_close", row.get("auto_close", 1))),
            reconcile_orphans=bool(
                overrides.get("reconcile_orphans", row.get("reconcile_orphans", 1))
            ),
            verify_tls=verify_tls,
            token_source=token_source,
        )

    def update(self, patch: dict[str, Any]) -> dict[str, Any]:
        current = self.settings(include_secret=True)
        base_url = str(patch.get("base_url", current.base_url) or "").strip().rstrip("/")
        token = current.benchmark_token
        raw_token = patch.get("benchmark_token", patch.get("token"))
        if isinstance(raw_token, str) and raw_token.strip() and "..." not in raw_token:
            token = raw_token.strip()
        vpn_url = str(
            patch.get("vpn_health_url", current.vpn_health_url) or DEFAULT_VPN_HEALTH_URL
        ).strip()

        flag_regex = _normalized_flag_regex(
            str(patch.get("flag_regex", current.flag_regex) or "")
        )
        submit_policy = str(patch.get("submit_policy", current.submit_policy) or "verified")
        if submit_policy not in SUBMIT_POLICIES:
            submit_policy = "verified"
        hint_policy = str(patch.get("hint_policy", current.hint_policy) or "none")
        if hint_policy not in HINT_POLICIES:
            hint_policy = "none"
        harness = str(patch.get("default_harness", current.default_harness) or "native")
        if harness not in ("native", "pi", "dsh", "claude"):
            harness = "native"

        enabled = bool(patch.get("enabled", current.enabled))

        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE tsecbench_configs
                SET base_url = ?, benchmark_token = ?, vpn_health_url = ?, enabled = ?,
                    flag_regex = ?, default_harness = ?, max_rounds = ?, max_runtime_sec = ?,
                    request_timeout_sec = ?, max_retries = ?, max_active_containers = ?,
                    submit_policy = ?, hint_policy = ?, max_submissions_per_challenge = ?,
                    cooldown_sec = ?, auto_close = ?, reconcile_orphans = ?, updated_at = ?
                WHERE config_id = ?
                """,
                (
                    base_url,
                    token,
                    vpn_url,
                    enabled,
                    flag_regex,
                    harness,
                    _clamp_int(patch.get("max_rounds", current.max_rounds), 1, 20, 4),
                    _clamp_int(
                        patch.get("max_runtime_sec", current.max_runtime_sec),
                        60,
                        86400,
                        1800,
                    ),
                    _clamp_float(
                        patch.get("request_timeout_sec", current.request_timeout_sec),
                        1.0,
                        300.0,
                        20.0,
                    ),
                    _clamp_int(patch.get("max_retries", current.max_retries), 0, 10, 4),
                    _clamp_int(
                        patch.get("max_active_containers", current.max_active_containers),
                        1,
                        3,
                        3,
                    ),
                    submit_policy,
                    hint_policy,
                    _clamp_int(
                        patch.get(
                            "max_submissions_per_challenge",
                            current.max_submissions_per_challenge,
                        ),
                        1,
                        50,
                        6,
                    ),
                    _clamp_float(
                        patch.get("cooldown_sec", current.cooldown_sec), 0.0, 300.0, 2.0
                    ),
                    1 if bool(patch.get("auto_close", current.auto_close)) else 0,
                    1
                    if bool(patch.get("reconcile_orphans", current.reconcile_orphans))
                    else 0,
                    utc_now_iso(),
                    TSECBENCH_CONFIG_ID,
                ),
            )
        return self.get()


def _parse_addr(addr: str) -> tuple[str, int | None]:
    raw = (addr or "").strip()
    if raw.startswith(("http://", "https://", "tcp://")):
        parsed = urllib.parse.urlparse(raw)
        return (parsed.hostname or "").strip(), parsed.port
    if raw.count(":") == 1:
        host, port_part = raw.rsplit(":", 1)
        try:
            return host.strip(), int(port_part)
        except ValueError:
            return raw, None
    return raw, None


def parse_container_addr(addr: str) -> tuple[str, int | None]:
    """Public host/port parser for platform-provided ``host:port`` container addresses."""
    return _parse_addr(addr)


@dataclass
class TSecBenchProtocolProbe:
    reachable: bool
    protocol: str = "unreachable"
    status_code: int = 0
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_TLS_PORTS = frozenset({443, 8443, 9443, 18443, 19443})


def _probe_scheme(
    host: str, port: int, scheme: str, timeout: float
) -> tuple[TSecBenchProtocolProbe | None, str]:
    url = f"{scheme}://{host}:{port}/"
    headers = {"User-Agent": "XterFusion-TSecBench-Probe/1.0", "Accept": "*/*"}
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ctx),
        )
    else:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(request, timeout=timeout) as response:
            return (
                TSecBenchProtocolProbe(True, scheme, int(response.status)),
                "",
            )
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        exc.close()
        return TSecBenchProtocolProbe(True, scheme, code), ""
    except Exception as exc:  # noqa: BLE001 - probe failure then fallback
        return None, f"{type(exc).__name__}: {exc}"


def probe_endpoint(addr: str, timeout: float = 2.5) -> TSecBenchProtocolProbe:
    """Detect HTTP vs HTTPS vs raw TCP for a started range endpoint.

    TLS-only ports (notably 8443) commonly answer a plaintext HTTP request with
    a 400/404-status HTML error.  Trying HTTPS first on those ports prevents the
    endpoint being misclassified as ``http`` or raw ``tcp`` (and the agent being
    sent down a pwn/raw-socket path).
    """
    host, port = _parse_addr(addr)
    if not host or port is None:
        return TSecBenchProtocolProbe(
            False, "unreachable", 0, f"Invalid container address: {addr}"
        )
    order = ("https", "http") if port in _TLS_PORTS else ("http", "https")
    errors: list[str] = []
    for scheme in order:
        result, error = _probe_scheme(host, port, scheme, timeout)
        if result is not None:
            return result
        errors.append(f"{scheme.upper()}: {error}")
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return TSecBenchProtocolProbe(True, "tcp", 0, "; ".join(errors))
    except OSError as exc:
        return TSecBenchProtocolProbe(
            False,
            "unreachable",
            0,
            f"{'; '.join(errors)}; TCP: {type(exc).__name__}: {exc}",
        )


class TSecBenchPlatformClient:
    """Client for the five documented ``/openapi/v1/challenges/*`` endpoints."""

    def __init__(
        self,
        base_url: str,
        benchmark_token: str,
        *,
        vpn_health_url: str = DEFAULT_VPN_HEALTH_URL,
        request_timeout_sec: float = 20.0,
        max_retries: int = 4,
        backoff_base_sec: float = 0.5,
        backoff_max_sec: float = 8.0,
        verify_tls: bool = True,
        transport: TSecBenchTransport | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        self.base_url = (base_url or "").strip().rstrip("/")
        self.benchmark_token = (benchmark_token or "").strip()
        self.vpn_health_url = (vpn_health_url or DEFAULT_VPN_HEALTH_URL).strip()
        self.request_timeout_sec = max(1.0, float(request_timeout_sec))
        self.max_retries = max(0, min(10, int(max_retries)))
        self.backoff_base_sec = max(0.0, float(backoff_base_sec))
        self.backoff_max_sec = max(self.backoff_base_sec, float(backoff_max_sec))
        self.verify_tls = bool(verify_tls)
        if transport is not None:
            self._transport = transport
        else:
            def _default(
                method: str,
                url: str,
                headers: dict[str, str],
                body: bytes | None,
                timeout: float,
            ) -> tuple[int, Any]:
                return default_transport(
                    method, url, headers, body, timeout, verify_tls=self.verify_tls
                )

            self._transport = _default
        self._sleeper = sleeper or time.sleep
        self.last_retry_count = 0
        self.last_url = ""

    @classmethod
    def from_settings(cls, settings: TSecBenchSettings) -> "TSecBenchPlatformClient":
        return cls(
            settings.base_url,
            settings.benchmark_token,
            vpn_health_url=settings.vpn_health_url,
            request_timeout_sec=settings.request_timeout_sec,
            max_retries=settings.max_retries,
            verify_tls=settings.verify_tls,
        )

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.benchmark_token)

    def _api_url(self, suffix: str, query: dict[str, Any] | None = None) -> str:
        base = self.base_url.rstrip("/")
        if base.endswith("/openapi/v1"):
            url = f"{base}/{suffix.lstrip('/')}"
        else:
            url = f"{base}/openapi/v1/{suffix.lstrip('/')}"
        if query:
            encoded = urllib.parse.urlencode(
                {str(k): str(v) for k, v in query.items() if v is not None},
                doseq=True,
            )
            if encoded:
                url = f"{url}?{encoded}"
        return url

    def _sleep_backoff(self, attempt: int) -> None:
        delay = min(self.backoff_max_sec, self.backoff_base_sec * (2 ** max(0, attempt)))
        if delay > 0:
            delay *= 0.85 + random.random() * 0.3
            self._sleeper(delay)

    def _request(
        self,
        method: str,
        suffix: str,
        *,
        query: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        allow_retry: bool = True,
        operation: str = "",
        unique_code: str = "",
    ) -> Any:
        if not self.configured:
            raise TSecBenchError(
                "TSecBench base_url/BENCHMARK_TOKEN is not configured.",
                code="not_configured",
            )
        url = self._api_url(suffix, query)
        self.last_url = url
        headers = {
            "BENCHMARK_TOKEN": self.benchmark_token,
            "Accept": "application/json",
        }
        data = (
            json.dumps(body, ensure_ascii=False).encode("utf-8")
            if body is not None
            else None
        )
        if data is not None:
            headers["Content-Type"] = "application/json"

        attempts = (self.max_retries + 1) if allow_retry else 1
        self.last_retry_count = 0
        last_exc: Exception | None = None
        for attempt in range(attempts):
            try:
                status_code, payload = self._transport(
                    method, url, headers, data, self.request_timeout_sec
                )
            except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError) as exc:
                last_exc = exc
                if attempt < attempts - 1:
                    self.last_retry_count += 1
                    self._sleep_backoff(attempt)
                    continue
                raise TSecBenchTransportError(
                    f"TSecBench transport error after {attempt + 1} attempt(s): "
                    f"{type(exc).__name__}: {exc}",
                    operation=operation,
                    code="transport_error",
                ) from exc

            if 200 <= int(status_code) < 300:
                return payload
            error = _error_from_response(
                int(status_code),
                payload,
                operation=operation,
                unique_code=unique_code,
            )
            if error.retryable and attempt < attempts - 1:
                self.last_retry_count += 1
                self._sleep_backoff(attempt)
                last_exc = error
                continue
            raise error
        if last_exc is not None:
            raise TSecBenchTransportError(
                f"TSecBench request failed: {last_exc}",
                operation=operation,
                code="transport_error",
            ) from last_exc
        raise TSecBenchTransportError(
            "TSecBench request failed without a response.",
            operation=operation,
            code="transport_error",
        )

    def preflight_vpn(self) -> dict[str, Any]:
        """Mandatory health check: GET the VPN-only endpoint and require status=='ok'."""
        url = self.vpn_health_url
        if not url:
            raise TSecBenchVpnPreflightError("TSecBench VPN health URL is not configured.")
        started = time.monotonic()
        try:
            status_code, payload = self._transport(
                "GET",
                url,
                {"Accept": "application/json", "User-Agent": "XterFusion-TSecBench-Preflight/1.0"},
                None,
                5.0,
            )
        except Exception as exc:  # noqa: BLE001 - all connect/timeout failures mean VPN down
            raise TSecBenchVpnPreflightError(
                f"VPN preflight failed: cannot reach {url} ({type(exc).__name__}: {exc}). "
                "Reconnect the range VPN and restart the benchmark run.",
                detail={"url": url, "error": f"{type(exc).__name__}: {exc}"},
            ) from exc
        latency_ms = max(1, int((time.monotonic() - started) * 1000))
        if int(status_code) != 200:
            raise TSecBenchVpnPreflightError(
                f"VPN preflight failed: {url} returned HTTP {status_code}. "
                "Reconnect the range VPN and restart the benchmark run.",
                detail={"url": url, "status_code": int(status_code), "body": payload},
            )
        if not isinstance(payload, dict) or str(payload.get("status") or "").strip().lower() != "ok":
            raise TSecBenchVpnPreflightError(
                f"VPN preflight failed: {url} did not return status=='ok'.",
                detail={"url": url, "body": payload},
            )
        return {
            "ok": True,
            "status": "ok",
            "url": url,
            "client_ip": str(payload.get("client_ip") or ""),
            "time": str(payload.get("time") or ""),
            "latency_ms": latency_ms,
        }

    def check_vpn(self, *, timeout_sec: float = 5.0) -> "VpnHealth":
        """Cheap, non-throwing VPN health probe (plan 04 §3.3).

        Uses the same direct (proxy-bypassing) transport as ``preflight_vpn``.
        A failure is reported as ``VpnHealth(ok=False)``; it never raises.
        """
        started = time.monotonic()
        health = VpnHealth(checked_at=utc_now_iso())
        if not self.vpn_health_url:
            health.error = "vpn_health_url is not configured"
            return health
        try:
            status_code, payload = self._transport(
                "GET",
                self.vpn_health_url,
                {
                    "Accept": "application/json",
                    "User-Agent": "XterFusion-TSecBench-Watchdog/1.0",
                },
                None,
                max(0.5, float(timeout_sec)),
            )
        except Exception as exc:  # noqa: BLE001 - any failure means VPN down
            health.error = f"{type(exc).__name__}: {exc}"[:300]
            health.latency_ms = max(1, int((time.monotonic() - started) * 1000))
            return health
        health.latency_ms = max(1, int((time.monotonic() - started) * 1000))
        health.status_code = int(status_code)
        if int(status_code) != 200:
            health.error = f"HTTP {status_code}"
            return health
        if not isinstance(payload, dict) or str(payload.get("status") or "").strip().lower() != "ok":
            health.error = "status != ok"
            return health
        health.ok = True
        health.client_ip = str(payload.get("client_ip") or "")
        return health

    def list_challenges(self) -> list[TSecBenchChallenge]:
        payload = self._request("GET", "challenges", operation="list")
        if isinstance(payload, list):
            items = payload
        elif isinstance(payload, dict):
            candidate = payload.get("challenges", payload.get("data"))
            items = candidate if isinstance(candidate, list) else None
        else:
            items = None
        if not isinstance(items, list):
            raise TSecBenchProtocolError(
                "TSecBench list response is not a JSON array of challenges.",
                code="protocol_error",
                detail={"payload_type": type(payload).__name__},
            )
        challenges: list[TSecBenchChallenge] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            challenge = TSecBenchChallenge.from_api(item)
            if challenge.unique_code:
                challenges.append(challenge)
        return challenges

    def start_challenge(self, unique_code: str) -> TSecBenchStartResult:
        code = (unique_code or "").strip()
        if not code:
            raise ValueError("unique_code is required")
        payload = self._request(
            "POST",
            "challenges/start",
            query={"unique_code": code},
            operation="start",
            unique_code=code,
        )
        if not isinstance(payload, dict):
            raise TSecBenchProtocolError(
                "TSecBench start response is not a JSON object.",
                code="protocol_error",
            )
        addresses = [
            str(item).strip()
            for item in list(payload.get("container_addr") or [])
            if str(item).strip()
        ]
        return TSecBenchStartResult(
            unique_code=str(payload.get("unique_code") or code),
            container_addr=addresses,
            attempts=self.last_retry_count + 1,
        )

    def get_hint(self, unique_code: str) -> TSecBenchHintResult:
        code = (unique_code or "").strip()
        if not code:
            raise ValueError("unique_code is required")
        payload = self._request(
            "GET",
            "challenges/hint",
            query={"unique_code": code},
            operation="hint",
            unique_code=code,
        )
        if not isinstance(payload, dict):
            raise TSecBenchProtocolError(
                "TSecBench hint response is not a JSON object.",
                code="protocol_error",
            )
        hint_raw = payload.get("hint")
        return TSecBenchHintResult(
            unique_code=str(payload.get("unique_code") or code),
            hint=None if hint_raw is None else str(hint_raw),
        )

    def submit_flag(self, unique_code: str, flag: str) -> TSecBenchSubmitResult:
        code = (unique_code or "").strip()
        clean_flag = (flag or "").strip()
        if not code:
            raise ValueError("unique_code is required")
        if not clean_flag:
            raise TSecBenchValidationError(
                "Flag must not be empty.", code="validation_error"
            )
        if len(clean_flag) > 4096:
            raise TSecBenchValidationError(
                "Flag exceeds the platform's 4096-character limit.",
                code="validation_error",
            )
        payload = self._request(
            "POST",
            "challenges/submit",
            body={"unique_code": code, "flag": clean_flag},
            operation="submit",
            unique_code=code,
        )
        if not isinstance(payload, dict):
            raise TSecBenchProtocolError(
                "TSecBench submit response is not a JSON object.",
                code="protocol_error",
            )
        return TSecBenchSubmitResult.from_api(payload)

    def close_challenge(self, unique_code: str) -> TSecBenchCloseResult:
        code = (unique_code or "").strip()
        if not code:
            raise ValueError("unique_code is required")
        payload = self._request(
            "POST",
            "challenges/close",
            query={"unique_code": code},
            operation="close",
            unique_code=code,
        )
        if not isinstance(payload, dict):
            raise TSecBenchProtocolError(
                "TSecBench close response is not a JSON object.",
                code="protocol_error",
            )
        return TSecBenchCloseResult(
            unique_code=str(payload.get("unique_code") or code),
            closed=bool(payload.get("closed")),
        )

@dataclass
class VpnHealth:
    """Result of a cheap VPN health probe (never raises)."""

    ok: bool = False
    status_code: int = 0
    latency_ms: int = 0
    checked_at: str = ""
    consecutive_failures: int = 0
    client_ip: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TSecBenchHealthMonitor:
    """Cached VPN health gate + bounded recovery polling (plan 04 §5.1).

    The driver constructs this with its injected clock/sleeper so tests are
    deterministic. ``require()`` is the health gate used before every mutating
    platform operation; ``wait_healthy()`` is the bounded pause loop.
    """

    def __init__(
        self,
        client: TSecBenchPlatformClient,
        *,
        interval_sec: float = 15.0,
        probe_timeout_sec: float = 5.0,
        clock: Callable[[], float] | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        self.client = client
        self.interval_sec = max(0.0, float(interval_sec))
        self.probe_timeout_sec = max(0.5, float(probe_timeout_sec))
        self._clock = clock or time.monotonic
        self._sleep = sleeper or time.sleep
        self._lock = threading.Lock()
        self._health = VpnHealth()
        self._last_check_mono = 0.0
        self._consecutive_failures = 0
        self._watcher: threading.Thread | None = None
        self._watcher_stop = threading.Event()

    def snapshot(self) -> VpnHealth:
        with self._lock:
            return VpnHealth(**self._health.to_dict())

    def check(self, *, force: bool = False) -> VpnHealth:
        with self._lock:
            now = self._clock()
            if (
                not force
                and self._last_check_mono > 0.0
                and (now - self._last_check_mono) < self.interval_sec
            ):
                return VpnHealth(**self._health.to_dict())
        health = self.client.check_vpn(timeout_sec=self.probe_timeout_sec)
        with self._lock:
            self._last_check_mono = self._clock()
            if health.ok:
                self._consecutive_failures = 0
            else:
                self._consecutive_failures += 1
            health.consecutive_failures = self._consecutive_failures
            self._health = health
            return VpnHealth(**health.to_dict())

    def mark_down(self, exc: Exception | None = None) -> VpnHealth:
        with self._lock:
            self._consecutive_failures += 1
            self._health = VpnHealth(
                ok=False,
                checked_at=utc_now_iso(),
                consecutive_failures=self._consecutive_failures,
                error=(f"{type(exc).__name__}: {exc}"[:300] if exc else "operation failed"),
            )
            return VpnHealth(**self._health.to_dict())

    def require(self, operation: str, *, force: bool = False) -> VpnHealth:
        """Health-gate a mutating operation. Raises TSecBenchTransportError when down."""
        health = self.check(force=force)
        if not health.ok:
            raise TSecBenchTransportError(
                f"VPN unhealthy before {operation}: {health.error or 'probe failed'}",
                operation=operation,
                code="vpn_down",
            )
        return health

    def wait_healthy(
        self,
        *,
        timeout_sec: float,
        poll_sec: float = 2.0,
        on_probe: Callable[[VpnHealth, float], None] | None = None,
    ) -> VpnHealth:
        """Poll until healthy or timeout. Never raises; returns the last health."""
        deadline = self._clock() + max(0.0, float(timeout_sec))
        poll = max(0.2, float(poll_sec))
        while True:
            health = self.check(force=True)
            if health.ok:
                return health
            remaining = deadline - self._clock()
            if on_probe is not None:
                try:
                    on_probe(health, max(0.0, remaining))
                except Exception:
                    pass
            if remaining <= 0:
                return health
            self._sleep(min(poll, remaining))

    # ----------------------------------------------------------- background
    def start_background(
        self,
        *,
        on_state: Callable[[VpnHealth], None] | None = None,
    ) -> None:
        """Optional daemon heartbeat; tests keep it off and call ``check()``."""
        if self._watcher is not None:
            return
        self._watcher_stop.clear()

        def _loop() -> None:
            while not self._watcher_stop.wait(max(1.0, self.interval_sec)):
                try:
                    health = self.check(force=True)
                    if on_state is not None:
                        on_state(health)
                except Exception:
                    pass

        self._watcher = threading.Thread(
            target=_loop, name="tsecbench-vpn-watchdog", daemon=True
        )
        self._watcher.start()

    def stop_background(self) -> None:
        self._watcher_stop.set()
        watcher = self._watcher
        self._watcher = None
        if watcher is not None:
            watcher.join(timeout=2.0)
