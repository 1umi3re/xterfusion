"""Append-only recording of every LLM call made through the runtime providers.

The runtime already reports tokens/cost/latency on :class:`LLMResponse`, but
nothing persisted them per call and nothing made the exact request/response
reconstructable when an operator had to explain a decision.  ``LLMRecorder``
stores one ``llm_calls`` row per invocation with:

* routing metadata (task, role, provider, model, tier, status);
* accounting (tokens, cost, latency) and a redacted error string;
* SHA-256 fingerprints of the request/response bodies;
* optionally the bodies themselves (``capture_bodies``) — always redacted and
  capped so enabling debugging cannot leak API keys or store unbounded data.

``wrap_provider()`` returns a transparent proxy that records both successful and
raising calls while returning the provider's original response object untouched,
so recording can be switched on without changing provider semantics.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, is_dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import time
from typing import Any

from xterfusion.models import new_id, utc_now_iso
from xterfusion.storage.db import StateStore


MAX_ERROR_CHARS = 1200
REDACTED_VALUE = "***"

_LLM_CALLS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS llm_calls (
    call_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT '',
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    tier TEXT NOT NULL DEFAULT '',
    tokens_in INTEGER NOT NULL DEFAULT 0,
    tokens_out INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'success',
    error TEXT NOT NULL DEFAULT '',
    request_sha256 TEXT NOT NULL DEFAULT '',
    response_sha256 TEXT NOT NULL DEFAULT '',
    request_body TEXT NOT NULL DEFAULT '',
    response_body TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT ''
)
""".strip()

_LLM_CALLS_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_llm_calls_task_created "
    "ON llm_calls(task_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_llm_calls_status_created "
    "ON llm_calls(status, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_llm_calls_provider_created "
    "ON llm_calls(provider, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_llm_calls_created ON llm_calls(created_at)",
)

_INSERT_SQL = """
INSERT INTO llm_calls
(call_id, task_id, role, provider, model, tier, tokens_in, tokens_out, cost_usd,
 latency_ms, status, error, request_sha256, response_sha256, request_body,
 response_body, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
""".strip()


# --------------------------------------------------------------------------- redaction

_AUTH_HEADER_RE = re.compile(r"(?i)\b(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;\"']+")
_BEARER_RE = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=\-]{8,}")
_SECRET_PAIR_RE = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|"
    r"password|passwd|pwd|secret|client[_-]?secret|x-api-key|private[_-]?key|"
    r"session[_-]?key)\b(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_API_KEY_TOKEN_RE = re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_\-]{12,}")

_SENSITIVE_KEY_TOKENS = frozenset(
    {
        "token",
        "secret",
        "password",
        "passwd",
        "pwd",
        "authorization",
        "bearer",
        "credential",
        "credentials",
        "cookie",
        "apikey",
        "authtoken",
        "accesstoken",
        "refreshtoken",
        "clientsecret",
        "privatekey",
        "xapikey",
    }
)


def _truncate(text: str, cap: int, marker: str = "…[truncated]") -> str:
    if cap <= 0:
        return ""
    if len(text) <= cap:
        return text
    if cap <= len(marker):
        return text[:cap]
    return text[: cap - len(marker)] + marker


def redact_secrets(text: Any, max_chars: int = MAX_ERROR_CHARS) -> str:
    """Scrub credential-looking material from a free-form string."""
    raw = "" if text is None else str(text)
    if not raw:
        return ""
    scrubbed = _AUTH_HEADER_RE.sub(lambda m: f"{m.group(1)}{REDACTED_VALUE}", raw)
    scrubbed = _BEARER_RE.sub(lambda m: f"{m.group(1)} {REDACTED_VALUE}", scrubbed)
    scrubbed = _SECRET_PAIR_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{REDACTED_VALUE}", scrubbed
    )
    scrubbed = _API_KEY_TOKEN_RE.sub("sk-***", scrubbed)
    return _truncate(scrubbed, max_chars)


def _is_sensitive_key(key: Any) -> bool:
    """True for body keys that must never be persisted verbatim."""
    normalized = re.sub(r"[^a-z0-9]+", "_", str(key or "").lower()).strip("_")
    if not normalized:
        return False
    parts = set(normalized.split("_"))
    if parts & _SENSITIVE_KEY_TOKENS:
        return True
    if "api" in parts and "key" in parts:
        return True
    return normalized in {"privatekey", "apikey", "authtoken", "accesstoken", "refreshtoken"}


def _redact_structure(value: Any) -> Any:
    """Recursively redact sensitive dict keys and credential text inside strings."""
    if isinstance(value, Mapping):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            redacted[key_text] = (
                REDACTED_VALUE if _is_sensitive_key(key_text) else _redact_structure(item)
            )
        return redacted
    if isinstance(value, (list, tuple)):
        return [_redact_structure(item) for item in value]
    if isinstance(value, (bytes, bytearray)):
        return redact_secrets(bytes(value).decode("utf-8", errors="replace"))
    if isinstance(value, str):
        return redact_secrets(value)
    if is_dataclass(value) and not isinstance(value, type):
        return _redact_structure(asdict(value))
    return value


def _serialize_body(value: Any) -> str:
    """Canonical text form of a request/response body (stable for hashing)."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return str(value)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _elapsed_ms(started: float) -> int:
    return max(1, int((time.monotonic() - started) * 1000))


def _tier_text(tier: Any) -> str:
    if tier is None:
        return ""
    return str(getattr(tier, "value", tier))[:32]


def ensure_llm_calls_schema(store: StateStore) -> None:
    """Create the ``llm_calls`` table and its indexes (idempotent)."""
    store.execute(_LLM_CALLS_TABLE_SQL)
    for index_sql in _LLM_CALLS_INDEXES:
        store.execute(index_sql)


class LLMRecorder:
    """Persist per-call LLM accounting + fingerprints (optionally redacted bodies)."""

    def __init__(
        self,
        store: StateStore,
        capture_bodies: bool = False,
        body_cap_chars: int = 20000,
        retention_days: int = 30,
    ) -> None:
        self.store = store
        self.capture_bodies = bool(capture_bodies)
        self.body_cap_chars = max(32, _as_int(body_cap_chars, 20000))
        # ``retention_days <= 0`` disables prune() (keep records forever).
        self.retention_days = max(0, _as_int(retention_days, 30))
        self._schema_ready = False

    # ------------------------------------------------------------------ schema
    def _ensure_schema(self) -> None:
        if self._schema_ready:
            return
        ensure_llm_calls_schema(self.store)
        self._schema_ready = True

    # --------------------------------------------------------------- recording
    def record(
        self,
        provider: str = "",
        model: str = "",
        role: str = "",
        task_id: str = "",
        tier: Any = "",
        tokens_in: int = 0,
        tokens_out: int = 0,
        cost_usd: float = 0.0,
        latency_ms: int = 0,
        status: str = "success",
        error: str = "",
        request: Any = None,
        response: Any = None,
    ) -> str:
        """Persist one LLM call; returns the generated ``call_id``.

        SHA-256 fingerprints are always computed over the canonical *unredacted*
        body text so identical calls can be correlated; bodies are only stored
        when ``capture_bodies`` is enabled and are then redacted and capped.
        """
        self._ensure_schema()
        call_id = new_id("llm")
        created_at = utc_now_iso()
        request_text = _serialize_body(request)
        response_text = _serialize_body(response)
        request_sha = _sha256_text(request_text) if request_text else ""
        response_sha = _sha256_text(response_text) if response_text else ""
        request_body = self._stored_body(request) if self.capture_bodies else ""
        response_body = self._stored_body(response) if self.capture_bodies else ""
        status_text = (str(status or "success").strip().lower() or "success")[:32]
        error_text = redact_secrets(str(error or ""), MAX_ERROR_CHARS)
        with self.store.transaction() as conn:
            conn.execute(
                _INSERT_SQL,
                (
                    call_id,
                    str(task_id or ""),
                    str(role or ""),
                    str(provider or ""),
                    str(model or ""),
                    _tier_text(tier),
                    _as_int(tokens_in, 0),
                    _as_int(tokens_out, 0),
                    round(_as_float(cost_usd, 0.0), 8),
                    _as_int(latency_ms, 0),
                    status_text,
                    error_text,
                    request_sha,
                    response_sha,
                    request_body,
                    response_body,
                    created_at,
                ),
            )
        return call_id

    def _stored_body(self, value: Any) -> str:
        """Serialize + redact + cap an optional body for storage (or ``""``)."""
        if value is None:
            return ""
        text = _serialize_body(_redact_structure(value))
        return _truncate(text, self.body_cap_chars) if text else ""

    # ------------------------------------------------------------------ reads
    def list(
        self,
        task_id: str = "",
        status: str = "",
        provider: str = "",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Return recorded calls, newest first, with optional equality filters."""
        self._ensure_schema()
        clauses: list[str] = []
        params: list[Any] = []
        if task_id:
            clauses.append("task_id = ?")
            params.append(str(task_id))
        if status:
            clauses.append("status = ?")
            params.append(str(status))
        if provider:
            clauses.append("provider = ?")
            params.append(str(provider))
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        capped = max(1, min(_as_int(limit, 100), 1000))
        params.append(capped)
        return self.store.fetchall(
            f"SELECT * FROM llm_calls{where} ORDER BY created_at DESC, rowid DESC LIMIT ?",
            tuple(params),
        )

    def get(self, call_id: str) -> dict[str, Any] | None:
        self._ensure_schema()
        return self.store.fetchone(
            "SELECT * FROM llm_calls WHERE call_id = ?", (str(call_id),)
        )

    def stats(self, days: int = 7) -> dict[str, Any]:
        """Aggregate call/token/cost totals for the trailing *days* window."""
        self._ensure_schema()
        window = _as_int(days, 7)
        since = ""
        if window > 0:
            since = (datetime.now(timezone.utc) - timedelta(days=window)).isoformat()
        where = " WHERE created_at >= ?" if since else ""
        params: tuple[Any, ...] = (since,) if since else ()
        row = (
            self.store.fetchone(
                f"""
                SELECT COUNT(*) AS total_calls,
                       COALESCE(SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END), 0)
                           AS success_calls,
                       COALESCE(SUM(CASE WHEN status != 'success' THEN 1 ELSE 0 END), 0)
                           AS failed_calls,
                       COALESCE(SUM(tokens_in), 0) AS tokens_in,
                       COALESCE(SUM(tokens_out), 0) AS tokens_out,
                       COALESCE(SUM(cost_usd), 0) AS cost_usd,
                       COALESCE(AVG(latency_ms), 0) AS avg_latency_ms
                  FROM llm_calls{where}
                """,
                params,
            )
            or {}
        )
        providers = self.store.fetchall(
            f"SELECT provider, COUNT(*) AS calls FROM llm_calls{where} "
            "GROUP BY provider ORDER BY calls DESC, provider ASC",
            params,
        )
        roles = self.store.fetchall(
            f"SELECT role, COUNT(*) AS calls FROM llm_calls{where} "
            "GROUP BY role ORDER BY calls DESC, role ASC",
            params,
        )
        return {
            "days": window,
            "since": since,
            "total_calls": int(row.get("total_calls") or 0),
            "success_calls": int(row.get("success_calls") or 0),
            "failed_calls": int(row.get("failed_calls") or 0),
            "tokens_in": int(row.get("tokens_in") or 0),
            "tokens_out": int(row.get("tokens_out") or 0),
            "cost_usd": round(float(row.get("cost_usd") or 0.0), 8),
            "avg_latency_ms": round(float(row.get("avg_latency_ms") or 0.0), 1),
            "providers": {
                str(item.get("provider") or "unknown"): int(item.get("calls") or 0)
                for item in providers
            },
            "roles": {
                str(item.get("role") or "unknown"): int(item.get("calls") or 0)
                for item in roles
            },
        }

    # -------------------------------------------------------------- retention
    def prune(self, now: Any = None) -> int:
        """Delete rows older than ``retention_days``; returns the number removed.

        ``retention_days <= 0`` disables retention (returns 0).  ``now`` may be
        ``None`` (current UTC time), an aware/naive ``datetime``, or an ISO-8601
        string.
        """
        self._ensure_schema()
        if self.retention_days <= 0:
            return 0
        cutoff = self._cutoff_iso(now)
        with self.store.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM llm_calls WHERE created_at != '' AND created_at < ?",
                (cutoff,),
            )
        return int(cur.rowcount or 0)

    def _cutoff_iso(self, now: Any) -> str:
        moment: datetime
        if now is None:
            moment = datetime.now(timezone.utc)
        elif isinstance(now, datetime):
            moment = now
        elif isinstance(now, str):
            try:
                moment = datetime.fromisoformat(now.replace("Z", "+00:00"))
            except ValueError:
                moment = datetime.now(timezone.utc)
        else:
            try:
                moment = datetime.fromtimestamp(float(now), tz=timezone.utc)
            except (TypeError, ValueError, OSError):
                moment = datetime.now(timezone.utc)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        else:
            moment = moment.astimezone(timezone.utc)
        return (moment - timedelta(days=self.retention_days)).isoformat()

    # ------------------------------------------------------------- wrapping
    def wrap_provider(self, provider: Any, *, task_id: str = "") -> "_RecordingProviderProxy":
        """Return a transparent recording proxy around *provider*.

        The proxy forwards every attribute/method to the wrapped provider and
        only intercepts ``complete_text``/``complete_json``; the original
        response object is returned unchanged and exceptions are re-raised after
        being recorded.  Recording failures never affect provider semantics.
        """
        return _RecordingProviderProxy(self, provider, task_id=task_id)


class _RecordingProviderProxy:
    """Transparent per-call recorder for an :class:`LLMProvider`-like object."""

    def __init__(self, recorder: LLMRecorder, provider: Any, *, task_id: str = "") -> None:
        object.__setattr__(self, "_recorder", recorder)
        object.__setattr__(self, "_provider", provider)
        object.__setattr__(self, "_task_id", str(task_id or ""))

    def __getattr__(self, name: str) -> Any:
        return getattr(self._provider, name)

    @property
    def wrapped(self) -> Any:
        return self._provider

    def __repr__(self) -> str:
        return f"LLMRecorderProxy({self._provider!r})"

    # ----------------------------------------------------------- interception
    def complete_text(
        self,
        role: str,
        system_prompt: str,
        messages: list[dict[str, str]],
        tier: Any = None,
        *,
        budget_context: Any = None,
    ) -> Any:
        return self._record_call(
            "complete_text",
            role=role,
            system_prompt=system_prompt,
            payload_key="messages",
            payload_value=messages,
            tier=tier,
            budget_context=budget_context,
        )

    def complete_json(
        self,
        role: str,
        system_prompt: str,
        user_payload: dict[str, Any],
        tier: Any = None,
        *,
        budget_context: Any = None,
    ) -> Any:
        return self._record_call(
            "complete_json",
            role=role,
            system_prompt=system_prompt,
            payload_key="user_payload",
            payload_value=user_payload,
            tier=tier,
            budget_context=budget_context,
        )

    def _record_call(
        self,
        method_name: str,
        *,
        role: str,
        system_prompt: str,
        payload_key: str,
        payload_value: Any,
        tier: Any,
        budget_context: Any,
    ) -> Any:
        method = getattr(self._provider, method_name)
        request_body = {
            "role": str(role or ""),
            "system_prompt": str(system_prompt or ""),
            payload_key: payload_value,
        }
        call_kwargs: dict[str, Any] = {
            "role": role,
            "system_prompt": system_prompt,
            payload_key: payload_value,
        }
        if tier is not None:
            call_kwargs["tier"] = tier
        if budget_context is not None:
            call_kwargs["budget_context"] = budget_context

        started = time.monotonic()
        try:
            response = method(**call_kwargs)
        except Exception as exc:  # noqa: BLE001 - recorded then re-raised unchanged
            self._safe_record(
                role=role,
                request=request_body,
                response=None,
                status="failed",
                error=f"{type(exc).__name__}: {exc}",
                latency_ms=_elapsed_ms(started),
                tier=tier,
                response_model="",
            )
            raise
        provider_duration = _as_int(getattr(response, "duration_ms", 0), 0)
        latency_ms = provider_duration if provider_duration > 0 else _elapsed_ms(started)
        self._safe_record(
            role=role,
            request=request_body,
            response=self._response_payload(response),
            status="success",
            error="",
            latency_ms=latency_ms,
            tier=tier,
            response_model=str(getattr(response, "model_name", "") or ""),
            response_obj=response,
        )
        return response

    @staticmethod
    def _response_payload(response: Any) -> dict[str, Any]:
        if response is None:
            return {}
        return {
            "content": str(getattr(response, "content", "") or ""),
            "model_name": str(getattr(response, "model_name", "") or ""),
            "reasoning": str(getattr(response, "reasoning", "") or ""),
            "tokens_in": _as_int(getattr(response, "tokens_in", 0), 0),
            "tokens_out": _as_int(getattr(response, "tokens_out", 0), 0),
            "cost_usd": _as_float(getattr(response, "cost_usd", 0.0), 0.0),
            "duration_ms": _as_int(getattr(response, "duration_ms", 0), 0),
        }

    def _provider_label(self) -> str:
        label = str(
            getattr(self._provider, "profile_name", "")
            or getattr(self._provider, "provider", "")
            or type(self._provider).__name__
        )
        return label[:200]

    def _safe_record(
        self,
        *,
        role: str,
        request: Any,
        response: Any,
        status: str,
        error: str,
        latency_ms: int,
        tier: Any,
        response_model: str,
        response_obj: Any = None,
    ) -> None:
        """Best-effort recording; telemetry must never change provider semantics."""
        try:
            model = response_model or str(getattr(self._provider, "model_id", "") or "")
            tokens_in = _as_int(getattr(response_obj, "tokens_in", 0), 0)
            tokens_out = _as_int(getattr(response_obj, "tokens_out", 0), 0)
            cost_usd = _as_float(getattr(response_obj, "cost_usd", 0.0), 0.0)
            self._recorder.record(
                provider=self._provider_label(),
                model=model,
                role=str(role or ""),
                task_id=self._task_id,
                tier=tier,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
                cost_usd=cost_usd,
                latency_ms=latency_ms,
                status=status,
                error=error,
                request=request,
                response=response,
            )
        except Exception:  # noqa: BLE001 - recording is best-effort telemetry
            pass


__all__ = [
    "LLMRecorder",
    "MAX_ERROR_CHARS",
    "REDACTED_VALUE",
    "ensure_llm_calls_schema",
    "redact_secrets",
]
