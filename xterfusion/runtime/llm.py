"""Pluggable LLM Provider layer: OpenAI-compatible HTTP client + deterministic offline engine."""

from __future__ import annotations

from collections import deque
import contextvars
from dataclasses import dataclass, field
import json
import os
import re
import threading
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from xterfusion.models import ModelTier


# --------------------------------------------------------------------------- errors
class LLMError(RuntimeError):
    """Base class for LLM transport errors (kept a RuntimeError for compatibility)."""


class LLMTransientError(LLMError):
    """Retryable network/transport failure (SSL EOF, reset, timeout, 429/5xx)."""

    def __init__(
        self,
        message: str,
        *,
        retry_after_sec: float | None = None,
        status_code: int | None = None,
        error_class: str = "transient",
    ) -> None:
        super().__init__(message)
        self.retry_after_sec = retry_after_sec
        self.status_code = status_code
        self.error_class = error_class


class LLMTerminalError(LLMError):
    """Non-retryable failure (auth/4xx, malformed body, unconfigured profile)."""


@dataclass(frozen=True)
class LLMRetryPolicy:
    """Bounded same-session retry policy for transient LLM transport failures."""

    max_attempts: int = 3
    base_delay_sec: float = 1.0
    max_delay_sec: float = 8.0
    jitter_ratio: float = 0.0

    def delay_for(
        self, attempt: int, retry_after_sec: float | None = None
    ) -> float:
        if retry_after_sec is not None and float(retry_after_sec) > 0:
            return min(float(retry_after_sec), float(self.max_delay_sec))
        delay = float(self.base_delay_sec) * (2 ** max(0, int(attempt)))
        return max(0.0, min(float(self.max_delay_sec), delay))


def default_llm_retry_policy() -> LLMRetryPolicy:
    def _int_env(name: str, default: int) -> int:
        try:
            return max(1, int(os.environ.get(name, str(default))))
        except (TypeError, ValueError):
            return default

    def _float_env(name: str, default: float) -> float:
        try:
            return max(0.0, float(os.environ.get(name, str(default))))
        except (TypeError, ValueError):
            return default

    return LLMRetryPolicy(
        max_attempts=_int_env("XF_LLM_MAX_ATTEMPTS", 4),
        base_delay_sec=_float_env("XF_LLM_RETRY_BASE_DELAY_SEC", 2.0),
        max_delay_sec=_float_env("XF_LLM_RETRY_MAX_DELAY_SEC", 25.0),
    )


_RETRYABLE_HTTP_STATUS = {408, 425, 429, 500, 502, 503, 504}
_TERMINAL_HTTP_STATUS = {400, 401, 404, 405, 409, 410, 413, 415, 422}
_AUTH_TERMINAL_MARKERS = (
    "invalid_api_key",
    "incorrect api key",
    "invalid api key",
    "authentication_error",
    "unauthorized",
    "invalid token",
    "expired token",
    "account_deactivated",
    "insufficient_quota",
)


def _retry_after_seconds(exc: "urllib.error.HTTPError") -> float | None:
    try:
        raw = exc.headers.get("Retry-After") if exc.headers else None
        return float(raw) if raw else None
    except (TypeError, ValueError, AttributeError):
        return None


def classify_transport_error(exc: BaseException, *, url: str = "", timeout_sec: float = 0.0) -> LLMError:
    """Map a stdlib transport exception to a retryable/terminal LLM error."""
    netloc = urllib.parse.urlsplit(url).netloc if url else ""
    prefix = f"LLM connection failed to {netloc}" if netloc else "LLM connection failed"
    if isinstance(exc, urllib.error.HTTPError):
        detail = ""
        try:
            detail = exc.read().decode("utf-8", errors="replace")[:600]
        except Exception:
            pass
        message = f"LLM HTTP {exc.code} from {netloc}: {detail or exc.reason}"
        if exc.code in _RETRYABLE_HTTP_STATUS:
            return LLMTransientError(
                message,
                retry_after_sec=_retry_after_seconds(exc),
                status_code=exc.code,
                error_class=f"http_{exc.code}",
            )
        if exc.code == 403:
            lowered_detail = (detail or "").lower()
            if not any(m in lowered_detail for m in _AUTH_TERMINAL_MARKERS):
                return LLMTransientError(
                    message,
                    retry_after_sec=_retry_after_seconds(exc),
                    status_code=403,
                    error_class="http_403_transient",
                )
        return LLMTerminalError(message)
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        text = str(reason)
        lowered = text.lower()
        transient_markers = (
            "ssl",
            "eof",
            "remote end closed",
            "connection reset",
            "connection aborted",
            "connection refused",
            "timed out",
            "timeout",
            "name or service not known",
            "temporary failure",
        )
        if isinstance(reason, (TimeoutError, ConnectionResetError, ConnectionRefusedError)) or any(
            marker in lowered for marker in transient_markers
        ):
            return LLMTransientError(f"{prefix}: {reason}", error_class="urllib_transient")
        return LLMTerminalError(f"{prefix}: {reason}")
    if isinstance(exc, (TimeoutError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return LLMTransientError(f"{prefix}: {type(exc).__name__}: {exc}", error_class="socket")
    if isinstance(exc, LLMError):
        return exc
    return LLMTerminalError(f"{prefix}: {type(exc).__name__}: {exc}")


def run_with_retry(
    operation,
    *,
    policy: LLMRetryPolicy | None = None,
    sleeper=None,
    budget_context: Any = None,
    actor: str = "",
) -> Any:
    """Run ``operation`` with bounded backoff on LLMTransientError."""
    policy = policy or default_llm_retry_policy()
    sleeper = sleeper or time.sleep
    last: LLMTransientError | None = None
    for attempt in range(max(1, int(policy.max_attempts))):
        try:
            return operation()
        except LLMTransientError as exc:
            last = exc
            if attempt >= policy.max_attempts - 1:
                raise
            delay = policy.delay_for(attempt, exc.retry_after_sec)
            if budget_context is not None:
                try:
                    allowed, _reason = budget_context.llm_retry_allowed(delay_sec=delay)
                except Exception:
                    allowed = True
                if not allowed:
                    raise
                try:
                    budget_context.record_retry(
                        kind="llm", error_class=exc.error_class, actor=actor
                    )
                except Exception:
                    pass
            if delay > 0:
                sleeper(delay)
    if last is not None:
        raise last
    raise LLMTerminalError("LLM retry loop exhausted without a result.")


_LLM_RETRY_CONTEXT: contextvars.ContextVar[Any] = contextvars.ContextVar(
    "llm_retry_context", default=None
)


def fetch_json_with_retry(
    req: "urllib.request.Request",
    *,
    timeout_sec: float,
    policy: "LLMRetryPolicy | None" = None,
    sleeper=None,
    opener=None,
    actor: str = "",
) -> dict[str, Any]:
    """Open + decode a JSON HTTP response with classification and bounded retry."""
    budget_context = _LLM_RETRY_CONTEXT.get()

    def _attempt() -> dict[str, Any]:
        try:
            if opener is not None:
                with opener.open(req, timeout=timeout_sec) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
            else:
                with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
        except Exception as exc:  # noqa: BLE001 - re-raised as classified LLMError
            raise classify_transport_error(exc, url=req.full_url, timeout_sec=timeout_sec) from exc
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise LLMTerminalError(f"LLM returned non-JSON body: {raw[:300]}") from exc
        if not isinstance(parsed, dict):
            raise LLMTerminalError(f"LLM returned unexpected body: {raw[:300]}")
        return parsed

    return run_with_retry(
        _attempt,
        policy=policy,
        sleeper=sleeper,
        budget_context=budget_context,
        actor=actor,
    )


PROVIDER_FORMAT_OPENAI = "openai"
PROVIDER_FORMAT_ANTHROPIC = "anthropic"
PROVIDER_FORMAT_OPENAI_RESPONSES = "openai_responses"


def normalize_provider_format(value: str | None) -> str:
    """Normalize the free-form UI label into one of the 3 canonical wire formats."""
    raw = (value or "").strip().lower()
    if "responses" in raw:
        return PROVIDER_FORMAT_OPENAI_RESPONSES
    if "anthropic" in raw or "claude" in raw:
        return PROVIDER_FORMAT_ANTHROPIC
    return PROVIDER_FORMAT_OPENAI


def provider_format_label(value: str | None) -> str:
    fmt = normalize_provider_format(value)
    return {
        PROVIDER_FORMAT_OPENAI: "OpenAI Chat Completions",
        PROVIDER_FORMAT_ANTHROPIC: "Anthropic Messages",
        PROVIDER_FORMAT_OPENAI_RESPONSES: "OpenAI Responses API",
    }[fmt]


def _extract_json_object(text: str) -> dict[str, Any] | None:
    """Tolerant JSON extraction (handles ```json fences and reasoning preambles)."""
    if not text:
        return None
    raw = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", raw, re.DOTALL)
    if fence:
        raw = fence.group(1)
    try:
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        pass
    start = raw.find("{")
    if start < 0:
        return None
    depth = 0
    in_str = False
    escape = False
    for idx in range(start, len(raw)):
        ch = raw[idx]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                try:
                    obj = json.loads(raw[start : idx + 1])
                    return obj if isinstance(obj, dict) else None
                except json.JSONDecodeError:
                    return None
    return None


@dataclass
class LLMResponse:
    content: str
    parsed_json: dict[str, Any] | None
    model_name: str
    tier: ModelTier
    tokens_in: int
    tokens_out: int
    cost_usd: float
    duration_ms: int
    reasoning: str = ""
    provider: str = ""


class LLMProvider:
    """Abstract provider interface with explicit ModelTier routing (§2.3 principle 8)."""

    def complete_json(
        self,
        role: str,
        system_prompt: str,
        user_payload: dict[str, Any],
        tier: ModelTier = ModelTier.STANDARD,
        *,
        budget_context: Any = None,
    ) -> LLMResponse:
        raise NotImplementedError

    def complete_text(
        self,
        role: str,
        system_prompt: str,
        messages: list[dict[str, str]],
        tier: ModelTier = ModelTier.STANDARD,
        *,
        budget_context: Any = None,
    ) -> LLMResponse:
        """Natural-language conversation turn (used by the Web Console chat tab)."""
        raise NotImplementedError


class OpenAICompatibleProvider(LLMProvider):
    """Stdlib urllib OpenAI-compatible chat completions provider (configurable via env)."""

    TIER_COST_PER_1K = {
        ModelTier.FAST: 0.0004,
        ModelTier.STANDARD: 0.002,
        ModelTier.STRONG: 0.01,
    }

    def __init__(
        self,
        api_base: str | None = None,
        api_key: str | None = None,
        tier_models: dict[ModelTier, str] | None = None,
        timeout_sec: float = 30.0,
        retry_policy: LLMRetryPolicy | None = None,
        sleeper=None,
    ) -> None:
        self.api_base = (api_base or os.environ.get("XTERFUSION_API_BASE", "")).rstrip("/")
        self.api_key = api_key or os.environ.get("XTERFUSION_API_KEY", "")
        self.retry_policy = retry_policy or default_llm_retry_policy()
        self.sleeper = sleeper or time.sleep
        self.tier_models = tier_models or {
            ModelTier.FAST: os.environ.get("XTERFUSION_MODEL_FAST", "gpt-4o-mini"),
            ModelTier.STANDARD: os.environ.get("XTERFUSION_MODEL_STANDARD", "gpt-4o"),
            ModelTier.STRONG: os.environ.get("XTERFUSION_MODEL_STRONG", "o3-mini"),
        }
        self.timeout_sec = timeout_sec

    def is_configured(self) -> bool:
        return bool(self.api_base and self.api_key)

    def complete_json(
        self,
        role: str,
        system_prompt: str,
        user_payload: dict[str, Any],
        tier: ModelTier = ModelTier.STANDARD,
        *,
        budget_context: Any = None,
    ) -> LLMResponse:
        _LLM_RETRY_CONTEXT.set(budget_context)
        if not self.is_configured():
            raise LLMTerminalError(
                "OpenAICompatibleProvider requires XTERFUSION_API_BASE and XTERFUSION_API_KEY."
            )
        model = self.tier_models[tier]
        body = {
            "model": model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
            ],
        }
        req = urllib.request.Request(
            url=f"{self.api_base}/chat/completions",
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        t0 = time.monotonic()
        data = fetch_json_with_retry(
            req,
            timeout_sec=self.timeout_sec,
            policy=getattr(self, "retry_policy", None),
            sleeper=getattr(self, "sleeper", None),
            actor=f"env:{self.__class__.__name__}",
        )
        elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
        content = data["choices"][0]["message"]["content"]
        usage = data.get("usage", {})
        tokens_in = int(usage.get("prompt_tokens", 200))
        tokens_out = int(usage.get("completion_tokens", 120))
        cost = ((tokens_in + tokens_out) / 1000.0) * self.TIER_COST_PER_1K[tier]
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            parsed = None
        return LLMResponse(
            content=content,
            parsed_json=parsed,
            model_name=model,
            tier=tier,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=round(cost, 6),
            duration_ms=elapsed_ms,
        )


    def complete_text(
        self,
        role: str,
        system_prompt: str,
        messages: list[dict[str, str]],
        tier: ModelTier = ModelTier.STANDARD,
        *,
        budget_context: Any = None,
    ) -> LLMResponse:
        _LLM_RETRY_CONTEXT.set(budget_context)
        if not self.is_configured():
            raise LLMTerminalError(
                "OpenAICompatibleProvider requires XTERFUSION_API_BASE and XTERFUSION_API_KEY."
            )
        model = self.tier_models[tier]
        body = {
            "model": model,
            "temperature": 0.3,
            "messages": [{"role": "system", "content": system_prompt}]
            + [
                {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
                for m in messages
            ],
        }
        req = urllib.request.Request(
            url=f"{self.api_base}/chat/completions",
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        t0 = time.monotonic()
        data = fetch_json_with_retry(
            req,
            timeout_sec=self.timeout_sec,
            policy=getattr(self, "retry_policy", None),
            sleeper=getattr(self, "sleeper", None),
            actor=f"env:{self.__class__.__name__}",
        )
        elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
        message = (data.get("choices") or [{}])[0].get("message") or {}
        content = str(message.get("content") or "")
        usage = data.get("usage") or {}
        tokens_in = int(usage.get("prompt_tokens", 0))
        tokens_out = int(usage.get("completion_tokens", 0))
        cost = ((tokens_in + tokens_out) / 1000.0) * self.TIER_COST_PER_1K[tier]
        return LLMResponse(
            content=content,
            parsed_json=_extract_json_object(content),
            model_name=str(data.get("model") or model),
            tier=tier,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=round(cost, 6),
            duration_ms=elapsed_ms,
            reasoning=str(message.get("reasoning") or message.get("reasoning_content") or ""),
            provider="env:openai",
        )


class AnthropicProvider(LLMProvider):
    """Stdlib urllib Anthropic Messages API provider (supports ANTHROPIC_API_KEY)."""

    TIER_COST_PER_1K = {
        ModelTier.FAST: 0.0008,
        ModelTier.STANDARD: 0.003,
        ModelTier.STRONG: 0.015,
    }

    def __init__(
        self,
        api_base: str | None = None,
        api_key: str | None = None,
        tier_models: dict[ModelTier, str] | None = None,
        timeout_sec: float = 45.0,
    ) -> None:
        self.api_base = (
            api_base or os.environ.get("ANTHROPIC_API_BASE", "https://api.anthropic.com")
        ).rstrip("/")
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.tier_models = tier_models or {
            ModelTier.FAST: os.environ.get("XTERFUSION_CLAUDE_FAST", "claude-haiku-4-5"),
            ModelTier.STANDARD: os.environ.get("XTERFUSION_CLAUDE_STANDARD", "claude-sonnet-4-5"),
            ModelTier.STRONG: os.environ.get("XTERFUSION_CLAUDE_STRONG", "claude-opus-4-1"),
        }
        self.timeout_sec = timeout_sec

    def is_configured(self) -> bool:
        return bool(self.api_key)

    def complete_json(
        self,
        role: str,
        system_prompt: str,
        user_payload: dict[str, Any],
        tier: ModelTier = ModelTier.STANDARD,
        *,
        budget_context: Any = None,
    ) -> LLMResponse:
        _LLM_RETRY_CONTEXT.set(budget_context)
        if not self.is_configured():
            raise LLMTerminalError("AnthropicProvider requires ANTHROPIC_API_KEY.")
        model = self.tier_models[tier]
        body = {
            "model": model,
            "max_tokens": 2048,
            "temperature": 0.1,
            "system": f"{system_prompt}\nRespond strictly with valid JSON.",
            "messages": [
                {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)}
            ],
        }
        req = urllib.request.Request(
            url=f"{self.api_base}/v1/messages",
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
            },
            method="POST",
        )
        t0 = time.monotonic()
        data = fetch_json_with_retry(
            req,
            timeout_sec=self.timeout_sec,
            policy=getattr(self, "retry_policy", None),
            sleeper=getattr(self, "sleeper", None),
            actor=f"env:{self.__class__.__name__}",
        )
        elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
        blocks = data.get("content", [])
        text_parts = [b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
        content = "\n".join(text_parts).strip()
        usage = data.get("usage", {})
        tokens_in = int(usage.get("input_tokens", 200))
        tokens_out = int(usage.get("output_tokens", 120))
        cost = ((tokens_in + tokens_out) / 1000.0) * self.TIER_COST_PER_1K[tier]
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            parsed = None
        return LLMResponse(
            content=content,
            parsed_json=parsed,
            model_name=model,
            tier=tier,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=round(cost, 6),
            duration_ms=elapsed_ms,
        )


    def complete_text(
        self,
        role: str,
        system_prompt: str,
        messages: list[dict[str, str]],
        tier: ModelTier = ModelTier.STANDARD,
        *,
        budget_context: Any = None,
    ) -> LLMResponse:
        _LLM_RETRY_CONTEXT.set(budget_context)
        if not self.is_configured():
            raise LLMTerminalError("AnthropicProvider requires ANTHROPIC_API_KEY.")
        model = self.tier_models[tier]
        body = {
            "model": model,
            "max_tokens": 4096,
            "temperature": 0.3,
            "system": system_prompt,
            "messages": [
                {
                    "role": "assistant" if str(m.get("role")) == "assistant" else "user",
                    "content": str(m.get("content", "")),
                }
                for m in messages
            ],
        }
        req = urllib.request.Request(
            url=f"{self.api_base}/v1/messages",
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
            },
            method="POST",
        )
        t0 = time.monotonic()
        data = fetch_json_with_retry(
            req,
            timeout_sec=self.timeout_sec,
            policy=getattr(self, "retry_policy", None),
            sleeper=getattr(self, "sleeper", None),
            actor=f"env:{self.__class__.__name__}",
        )
        elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
        text_parts = [
            str(b.get("text") or "")
            for b in data.get("content") or []
            if isinstance(b, dict) and b.get("type") == "text"
        ]
        reasoning_parts = [
            str(b.get("thinking") or "")
            for b in data.get("content") or []
            if isinstance(b, dict) and b.get("type") == "thinking"
        ]
        usage = data.get("usage") or {}
        tokens_in = int(usage.get("input_tokens", 0))
        tokens_out = int(usage.get("output_tokens", 0))
        cost = ((tokens_in + tokens_out) / 1000.0) * self.TIER_COST_PER_1K[tier]
        content = "\n".join(p for p in text_parts if p).strip()
        return LLMResponse(
            content=content,
            parsed_json=_extract_json_object(content),
            model_name=str(data.get("model") or model),
            tier=tier,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=round(cost, 6),
            duration_ms=elapsed_ms,
            reasoning="\n".join(reasoning_parts),
            provider="env:anthropic",
        )


class DeterministicRuleProvider(LLMProvider):
    """Offline deterministic reasoning engine for zero-API-key MVP execution, demos, and CI."""

    TIER_COST = {
        ModelTier.FAST: 0.0005,
        ModelTier.STANDARD: 0.0015,
        ModelTier.STRONG: 0.005,
    }

    def complete_json(
        self,
        role: str,
        system_prompt: str,
        user_payload: dict[str, Any],
        tier: ModelTier = ModelTier.STANDARD,
        *,
        budget_context: Any = None,
    ) -> LLMResponse:
        if role == "goal_agent":
            out = self._goal_response(user_payload)
        elif role == "planner_agent":
            out = self._planner_response(user_payload)
        elif role == "worker_agent":
            out = self._worker_response(user_payload)
        else:
            out = {"status": "noop"}

        raw = json.dumps(out, ensure_ascii=False)
        tokens_in = max(50, len(json.dumps(user_payload)) // 4)
        tokens_out = max(30, len(raw) // 4)
        return LLMResponse(
            content=raw,
            parsed_json=out,
            model_name=f"deterministic-{tier.value}",
            tier=tier,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=self.TIER_COST[tier],
            duration_ms=5,
        )

    @staticmethod
    def _goal_response(payload: dict[str, Any]) -> dict[str, Any]:
        raw_goal = str(payload.get("raw_goal", ""))
        scope = payload.get("scope", {})
        ctf_meta = payload.get("ctf_meta")
        if isinstance(ctf_meta, dict) and ctf_meta:
            category = str(ctf_meta.get("category") or "auto").strip().lower()
            target_url = str(ctf_meta.get("target_url") or "").strip()
            tcp_host = str(ctf_meta.get("tcp_host") or "").strip()
            tcp_port = ctf_meta.get("tcp_port")
            attachments = list(ctf_meta.get("attachments") or [])

            targets_c: list[str] = list(scope.get("allowed_hosts", [])) + list(
                scope.get("allowed_domains", [])
            )
            ports_c: list[int] = list(scope.get("allowed_ports", []))
            primary_host = tcp_host or (targets_c[0] if targets_c else "workspace://local")
            primary_port = tcp_port if tcp_port is not None else (ports_c[0] if ports_c else None)

            cat_action_map = {
                "web": "ctf_web_solve",
                "pwn": "ctf_pwn_solve",
                "reverse": "ctf_reverse_solve",
                "crypto": "ctf_crypto_solve",
                "forensics": "ctf_forensics_misc_solve",
                "misc": "ctf_forensics_misc_solve",
            }
            solve_kind = cat_action_map.get(category, "ctf_forensics_misc_solve")
            if category == "auto":
                if target_url:
                    solve_kind = "ctf_web_solve"
                elif tcp_host and any("ELF" in str(a.get("magic", "")) for a in attachments):
                    solve_kind = "ctf_pwn_solve"
                elif any("ELF" in str(a.get("magic", "")) for a in attachments):
                    solve_kind = "ctf_reverse_solve"
                elif any("PCAP" in str(a.get("magic", "")) or "PNG" in str(a.get("magic", "")) for a in attachments):
                    solve_kind = "ctf_forensics_misc_solve"

            todos_ctf: list[dict[str, Any]] = []
            if attachments or solve_kind != "ctf_web_solve":
                todos_ctf.append(
                    {
                        "key": "ctf_triage",
                        "title": f"CTF 题目附件分诊与工作区初始化 ({category.upper()})",
                        "description": "列举题目附件、识别文件 Magic/熵值、安全解压压缩包并检索初步线索。",
                        "depends_on": [],
                        "required_facts": [],
                        "target_hint": "workspace://local",
                        "intent_template": {
                            "action_kind": "ctf_triage",
                            "target": "workspace://local",
                            "category": category,
                            "attachments": [a.get("rel_path") for a in attachments if isinstance(a, dict) and a.get("rel_path")],
                        },
                    }
                )
            solve_target = primary_host if solve_kind in ("ctf_web_solve", "ctf_pwn_solve") else "workspace://local"
            if solve_kind == "ctf_pwn_solve" and not tcp_host:
                solve_target = "workspace://local"
            todos_ctf.append(
                {
                    "key": "ctf_solve",
                    "title": f"CTF [{category.upper()}] 核心漏洞/逆向/密码/取证求解与脚本验证",
                    "description": f"执行 {solve_kind} 专项求解链路，编写 Git 版本化解题脚本并捕获可复现 Flag。",
                    "depends_on": ["ctf_triage"] if todos_ctf else [],
                    "required_facts": [],
                    "target_hint": solve_target,
                    "intent_template": {
                        "action_kind": solve_kind,
                        "target": solve_target,
                        "port": primary_port if solve_target != "workspace://local" else None,
                        "target_url": target_url,
                        "tcp_host": tcp_host,
                        "tcp_port": tcp_port,
                        "category": category,
                        "attachments": [a.get("rel_path") for a in attachments if isinstance(a, dict) and a.get("rel_path")],
                    },
                }
            )
            return {
                "objective": f"CTF [{category.upper()}] 题目自动分析与可复现 Flag 求解: {raw_goal}",
                "success_criteria": [
                    "完成题目附件静态/动态分诊并将产物归档至统一资产图",
                    "所有解题脚本通过 sandbox_write_script 纳入 Git 版本控制后再执行",
                    "捕获符合 flag_regex 约束的真实 Flag 并通过 IndependentVerifier 独立洁净复现",
                ],
                "initial_todos": todos_ctf,
                "ctf_meta": ctf_meta,
            }

        targets: list[str] = list(scope.get("allowed_hosts", [])) + list(
            scope.get("allowed_domains", [])
        )
        ports: list[int] = list(scope.get("allowed_ports", []))
        primary_target = targets[0] if targets else "127.0.0.1"
        primary_port = ports[0] if ports else 80

        todos = [
            {
                "key": "recon_http",
                "title": f"HTTP surface reconnaissance on {primary_target}:{primary_port}",
                "description": "Probe root and well-known endpoints within authorized scope.",
                "depends_on": [],
                "required_facts": [],
                "target_hint": primary_target,
                "intent_template": {
                    "action_kind": "web_recon",
                    "target": primary_target,
                    "port": primary_port,
                    "paths": [
                        "/",
                        "/robots.txt",
                        "/.env",
                        "/api/internal-hosts",
                        "/repo-leak",
                        "/backup.sql.bak",
                        "/api/users/1",
                        "/api/users/2",
                        "/search?q=' OR '1'='1",
                        "/flag",
                    ],
                },
            },
            {
                "key": "inspect_leaks",
                "title": "Validate discovered exposures and leaked repository metadata",
                "description": "Inspect exposed configuration/source endpoints and register candidate findings.",
                "depends_on": ["recon_http"],
                "required_facts": ["http_surface_mapped"],
                "target_hint": primary_target,
                "intent_template": {
                    "action_kind": "exposure_validation",
                    "target": primary_target,
                    "port": primary_port,
                },
            },
            {
                "key": "internal_discovery",
                "title": "Enumerate authorized internal hosts discovered from target",
                "description": "Ingest discovered internal hosts into unified Asset Graph and probe in-scope services.",
                "depends_on": ["recon_http"],
                "required_facts": ["internal_hosts_referenced"],
                "target_hint": primary_target,
                "intent_template": {
                    "action_kind": "internal_enum",
                    "target": primary_target,
                    "port": primary_port,
                },
            },
        ]
        return {
            "objective": f"Authorized end-to-end security assessment: {raw_goal}",
            "success_criteria": [
                "Map authorized assets into unified Asset Graph with anchor coverage",
                "Verify all candidate findings via Independent Verifier with SHA-256 raw evidence",
                "Zero out-of-scope or unapproved executions",
            ],
            "initial_todos": todos,
        }

    @staticmethod
    def _planner_response(payload: dict[str, Any]) -> dict[str, Any]:
        ready_todos = payload.get("ready_todos", [])
        hints = payload.get("human_hints", [])
        intents: list[dict[str, Any]] = []

        # Prioritize human steering hints if present
        for hint in hints:
            hint_text = str(hint.get("hint_text", ""))
            if "admin" in hint_text.lower() or "debug" in hint_text.lower() or "/" in hint_text:
                path_hint = "/debug" if "debug" in hint_text.lower() else "/admin"
                for tok in hint_text.split():
                    if tok.startswith("/"):
                        path_hint = tok.strip(".,;")
                        break
                intents.append(
                    {
                        "todo_id": "",
                        "title": f"Human-steered check: {path_hint}",
                        "summary": f"Operator steering hint: {hint_text}",
                        "action_kind": "steered_probe",
                        "params": {"path": path_hint, "hint": hint_text},
                    }
                )

        # Dispatch ready todos (at most 2 per round to maintain focus)
        for todo in ready_todos[:2]:
            tpl = todo.get("intent_template", {})
            intents.append(
                {
                    "todo_id": todo["todo_id"],
                    "title": todo["title"],
                    "summary": todo["description"],
                    "action_kind": tpl.get("action_kind", "web_recon"),
                    "params": tpl,
                }
            )

        return {"intents": intents}

    @staticmethod
    def _worker_response(payload: dict[str, Any]) -> dict[str, Any]:
        return {"strategy": payload.get("action_kind", "web_recon"), "ready": True}


    def complete_text(
        self,
        role: str,
        system_prompt: str,
        messages: list[dict[str, str]],
        tier: ModelTier = ModelTier.STANDARD,
        *,
        budget_context: Any = None,
    ) -> LLMResponse:
        last_user = ""
        for message in reversed(messages):
            if str(message.get("role")) == "user":
                last_user = str(message.get("content") or "")
                break
        content = (
            "当前运行时使用**内置确定性离线引擎**（未配置可运行的 LLM Profile），"
            "无法生成真实自然语言模型回复。\n\n"
            f"收到的问题：{last_user[:500]}\n\n"
            "请前往「系统 → LLM」页配置并激活一个可用 Profile（可先点「测试连接」验证），"
            "保存并激活后本对话会立即切换到真实模型。"
        )
        raw = json.dumps({"reply": content}, ensure_ascii=False)
        return LLMResponse(
            content=content,
            parsed_json={"reply": content},
            model_name="deterministic-offline",
            tier=tier,
            tokens_in=max(10, len(last_user) // 4),
            tokens_out=max(10, len(content) // 4),
            cost_usd=0.0,
            duration_ms=5,
            reasoning="Offline deterministic engine: no LLM API call was made.",
            provider="deterministic",
        )


class ProfileLLMProvider(LLMProvider):
    """LLM provider backed by an operator-configured Web Console ``llm_profiles`` row.

    This is the bridge that makes "LLM 配置" actually land in the runtime: the
    active DB profile (format / model / base URL / API key / proxy / rate limits /
    thinking mode) directly configures the HTTP client used by GoalAgent,
    PlannerAgent and the NativeHarness ReAct loop.
    """

    TIER_COST_PER_1K = {
        ModelTier.FAST: 0.0005,
        ModelTier.STANDARD: 0.002,
        ModelTier.STRONG: 0.01,
    }

    EFFORT_BUDGET = {"low": 1024, "medium": 4096, "high": 8192}

    def __init__(
        self,
        profile: dict[str, Any],
        api_key: str,
        *,
        key_source: str = "profile",
        timeout_sec: float = 90.0,
        retry_policy: LLMRetryPolicy | None = None,
        sleeper=None,
    ) -> None:
        self.retry_policy = retry_policy or default_llm_retry_policy()
        self.sleeper = sleeper or time.sleep
        self.profile = dict(profile or {})
        self.profile_id = str(self.profile.get("profile_id") or "")
        self.profile_name = str(self.profile.get("name") or self.profile_id or "LLM Profile")
        self.provider_format = normalize_provider_format(self.profile.get("provider_format"))
        self.model_id = str(self.profile.get("model_id") or "").strip()
        self.api_key = (api_key or "").strip()
        self.key_source = key_source
        default_base = {
            PROVIDER_FORMAT_ANTHROPIC: "https://api.anthropic.com",
            PROVIDER_FORMAT_OPENAI_RESPONSES: "https://api.openai.com/v1",
            PROVIDER_FORMAT_OPENAI: "https://api.openai.com/v1",
        }[self.provider_format]
        self.api_base = (str(self.profile.get("base_url") or "").strip() or default_base).rstrip("/")
        self.proxy_url = str(self.profile.get("proxy_url") or "").strip()
        self.rate_limit_rps = max(0, int(self.profile.get("rate_limit_rps") or 0))
        self.rate_limit_rpm = max(0, int(self.profile.get("rate_limit_rpm") or 0))
        self.context_window_k = max(0, int(self.profile.get("context_window_k") or 0))
        self.thinking_mode = str(self.profile.get("thinking_mode") or "enabled").strip().lower()
        self.thinking_effort = str(self.profile.get("thinking_effort") or "medium").strip().lower()
        self.timeout_sec = float(timeout_sec)
        self.tier_models = {tier: self.model_id for tier in ModelTier}

        self._lock = threading.Lock()
        self._last_call_mono = 0.0
        self._rpm_window: deque[float] = deque()
        self._opener = self._build_opener()
        self.fallback_provider: LLMProvider | None = None

    # ------------------------------------------------------------------ setup
    def _effective_thinking_effort(self, tier: ModelTier) -> str:
        """Escalate reasoning effort for STANDARD/STRONG tiers while preserving configured floor."""
        order = {"minimal": 0, "low": 1, "medium": 2, "high": 3}
        base = self.thinking_effort if self.thinking_effort in order else "medium"
        if tier == ModelTier.STRONG:
            return "high"
        if tier == ModelTier.STANDARD and order.get(base, 1) < order["medium"]:
            return "medium"
        return base

    def _build_opener(self) -> urllib.request.OpenerDirector | None:
        if not self.proxy_url:
            # Always bypass ambient HTTP_PROXY/HTTPS_PROXY for loopback endpoints.
            host = (urllib.parse.urlsplit(self.api_base).hostname or "").lower()
            if host in ("127.0.0.1", "localhost", "::1"):
                return urllib.request.build_opener(urllib.request.ProxyHandler({}))
            return None
        if self.proxy_url.lower().startswith("socks"):
            # stdlib urllib has no SOCKS support; surface it in describe() instead of
            # silently ignoring the operator's setting.
            self.proxy_unsupported = True
            return None
        self.proxy_unsupported = False
        handler = urllib.request.ProxyHandler(
            {"http": self.proxy_url, "https": self.proxy_url}
        )
        return urllib.request.build_opener(handler)

    def is_configured(self) -> bool:
        if not self.api_key or not self.model_id:
            return False
        if self.provider_format == PROVIDER_FORMAT_ANTHROPIC:
            return True
        return bool(self.api_base)

    def describe(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "profile_name": self.profile_name,
            "provider_format": self.provider_format,
            "provider_format_label": provider_format_label(self.provider_format),
            "model_id": self.model_id,
            "api_base": self.api_base,
            "has_api_key": bool(self.api_key),
            "key_source": self.key_source,
            "proxy_url": self.proxy_url,
            "proxy_applied": bool(self.proxy_url) and not getattr(self, "proxy_unsupported", False),
            "proxy_unsupported": bool(getattr(self, "proxy_unsupported", False)),
            "rate_limit_rps": self.rate_limit_rps,
            "rate_limit_rpm": self.rate_limit_rpm,
            "context_window_k": self.context_window_k,
            "thinking_mode": self.thinking_mode,
            "thinking_effort": self.thinking_effort,
        }

    # -------------------------------------------------------------- transport
    def _throttle(self) -> None:
        if not self.rate_limit_rps and not self.rate_limit_rpm:
            return
        while True:
            with self._lock:
                now = time.monotonic()
                wait = 0.0
                if self.rate_limit_rps:
                    min_interval = 1.0 / float(self.rate_limit_rps)
                    wait = max(wait, self._last_call_mono + min_interval - now)
                if self.rate_limit_rpm:
                    while self._rpm_window and now - self._rpm_window[0] >= 60.0:
                        self._rpm_window.popleft()
                    if len(self._rpm_window) >= self.rate_limit_rpm:
                        wait = max(wait, 60.0 - (now - self._rpm_window[0]))
                if wait <= 0:
                    self._last_call_mono = now
                    if self.rate_limit_rpm:
                        self._rpm_window.append(now)
                    return
            time.sleep(min(wait, 5.0))

    def _post_json(
        self,
        url: str,
        body: dict[str, Any],
        headers: dict[str, str],
    ) -> dict[str, Any]:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        return fetch_json_with_retry(
            req,
            timeout_sec=self.timeout_sec,
            policy=self.retry_policy,
            sleeper=self.sleeper,
            opener=self._opener,
            actor=f"profile:{self.profile_id or self.profile_name}",
        )

    @staticmethod
    def _default_headers() -> dict[str, str]:
        return {"Content-Type": "application/json"}

    def _maybe_strip_optional(self, body: dict[str, Any], error: RuntimeError) -> bool:
        """Retry-once support for OpenAI-compatible servers rejecting optional fields."""
        text = str(error).lower()
        if "http 400" not in text and "http 422" not in text:
            return False
        stripped = False
        for key in ("reasoning_effort", "response_format", "reasoning", "text"):
            if key in text and key in body:
                body.pop(key, None)
                stripped = True
        if not stripped and ("unsupported" in text or "unknown" in text or "unrecognized" in text):
            for key in ("reasoning_effort", "response_format"):
                if key in body:
                    body.pop(key)
                    stripped = True
        return stripped

    # --------------------------------------------------------------- requests
    def complete_json(
        self,
        role: str,
        system_prompt: str,
        user_payload: dict[str, Any],
        tier: ModelTier = ModelTier.STANDARD,
        *,
        budget_context: Any = None,
    ) -> LLMResponse:
        _LLM_RETRY_CONTEXT.set(budget_context)
        if not self.is_configured():
            raise LLMTerminalError(
                f"LLM profile '{self.profile_name}' is not runnable "
                "(missing API key, model id, or base URL)."
            )
        self._throttle()
        try:
            if self.provider_format == PROVIDER_FORMAT_ANTHROPIC:
                return self._complete_anthropic(role, system_prompt, user_payload, tier)
            if self.provider_format == PROVIDER_FORMAT_OPENAI_RESPONSES:
                return self._complete_openai_responses(role, system_prompt, user_payload, tier)
            return self._complete_openai_chat(role, system_prompt, user_payload, tier)
        except LLMError:
            if self.fallback_provider is not None:
                return self.fallback_provider.complete_json(
                    role, system_prompt, user_payload, tier=tier, budget_context=budget_context
                )
            raise

    def _complete_openai_chat(
        self,
        role: str,
        system_prompt: str,
        user_payload: dict[str, Any],
        tier: ModelTier,
        *,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        url = f"{self.api_base}/chat/completions"
        body: dict[str, Any] = {
            "model": self.model_id,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {
                    "role": "system",
                    "content": system_prompt + "\nRespond strictly with a single valid JSON object.",
                },
                {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
            ],
        }
        if max_tokens:
            body["max_tokens"] = int(max_tokens)
        if self.thinking_mode == "enabled":
            # Accepted by ZenMux / OpenAI o-series style endpoints; stripped on 400.
            body["reasoning_effort"] = self._effective_thinking_effort(tier)
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        t0 = time.monotonic()
        try:
            data = self._post_json(url, body, headers)
        except RuntimeError as exc:
            if not self._maybe_strip_optional(body, exc):
                raise
            data = self._post_json(url, body, headers)
        elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
        choice = (data.get("choices") or [{}])[0]
        message = choice.get("message") or {}
        content = message.get("content") or ""
        reasoning = str(message.get("reasoning") or message.get("reasoning_content") or "")
        usage = data.get("usage") or {}
        tokens_in = int(usage.get("prompt_tokens") or usage.get("input_tokens") or 0)
        tokens_out = int(usage.get("completion_tokens") or usage.get("output_tokens") or 0)
        return LLMResponse(
            content=content if isinstance(content, str) else json.dumps(content, ensure_ascii=False),
            parsed_json=_extract_json_object(content if isinstance(content, str) else ""),
            model_name=str(data.get("model") or self.model_id),
            tier=tier,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=self._cost(usage, tokens_in, tokens_out, tier),
            duration_ms=elapsed_ms,
            reasoning=reasoning,
            provider=f"profile:{self.provider_format}",
        )

    def _complete_openai_responses(
        self,
        role: str,
        system_prompt: str,
        user_payload: dict[str, Any],
        tier: ModelTier,
    ) -> LLMResponse:
        url = f"{self.api_base}/responses"
        body: dict[str, Any] = {
            "model": self.model_id,
            "input": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
            ],
            "text": {"format": {"type": "json_object"}},
        }
        if self.thinking_mode == "enabled":
            body["reasoning"] = {"effort": self._effective_thinking_effort(tier)}
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        t0 = time.monotonic()
        try:
            data = self._post_json(url, body, headers)
        except RuntimeError as exc:
            if not self._maybe_strip_optional(body, exc):
                raise
            data = self._post_json(url, body, headers)
        elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
        content = str(data.get("output_text") or "")
        reasoning = ""
        if not content:
            parts: list[str] = []
            for item in data.get("output") or []:
                if not isinstance(item, dict):
                    continue
                for chunk in item.get("content") or []:
                    if isinstance(chunk, dict):
                        if chunk.get("type") == "output_text":
                            parts.append(str(chunk.get("text") or ""))
                        elif chunk.get("type") == "reasoning_text":
                            reasoning += str(chunk.get("text") or "")
            content = "\n".join(p for p in parts if p)
        usage = data.get("usage") or {}
        tokens_in = int(usage.get("input_tokens") or usage.get("prompt_tokens") or 0)
        tokens_out = int(usage.get("output_tokens") or usage.get("completion_tokens") or 0)
        return LLMResponse(
            content=content,
            parsed_json=_extract_json_object(content),
            model_name=str(data.get("model") or self.model_id),
            tier=tier,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=self._cost(usage, tokens_in, tokens_out, tier),
            duration_ms=elapsed_ms,
            reasoning=reasoning,
            provider=f"profile:{self.provider_format}",
        )

    def _complete_anthropic(
        self,
        role: str,
        system_prompt: str,
        user_payload: dict[str, Any],
        tier: ModelTier,
    ) -> LLMResponse:
        url = f"{self.api_base}/v1/messages"
        body: dict[str, Any] = {
            "model": self.model_id,
            "max_tokens": 4096,
            "system": f"{system_prompt}\nRespond strictly with a single valid JSON object.",
            "messages": [
                {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)}
            ],
        }
        if self.thinking_mode == "enabled":
            body["thinking"] = {
                "type": "enabled",
                "budget_tokens": self.EFFORT_BUDGET.get(self.thinking_effort, 4096),
            }
            body["temperature"] = 1.0
        else:
            body["temperature"] = 0.1
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
        }
        t0 = time.monotonic()
        try:
            data = self._post_json(url, body, headers)
        except RuntimeError as exc:
            if not self._maybe_strip_optional(body, exc):
                raise
            data = self._post_json(url, body, headers)
        elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
        text_parts: list[str] = []
        reasoning_parts: list[str] = []
        for block in data.get("content") or []:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "text":
                text_parts.append(str(block.get("text") or ""))
            elif block.get("type") == "thinking":
                reasoning_parts.append(str(block.get("thinking") or ""))
        content = "\n".join(p for p in text_parts if p).strip()
        usage = data.get("usage") or {}
        tokens_in = int(usage.get("input_tokens") or 0)
        tokens_out = int(usage.get("output_tokens") or 0)
        return LLMResponse(
            content=content,
            parsed_json=_extract_json_object(content),
            model_name=str(data.get("model") or self.model_id),
            tier=tier,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=self._cost(usage, tokens_in, tokens_out, tier),
            duration_ms=elapsed_ms,
            reasoning="\n".join(reasoning_parts),
            provider=f"profile:{self.provider_format}",
        )

    def _cost(
        self,
        usage: dict[str, Any],
        tokens_in: int,
        tokens_out: int,
        tier: ModelTier,
    ) -> float:
        reported = usage.get("cost")
        if reported is not None:
            try:
                return round(float(reported), 8)
            except (TypeError, ValueError):
                pass
        return round(((tokens_in + tokens_out) / 1000.0) * self.TIER_COST_PER_1K[tier], 6)

    # ------------------------------------------------------------ self-test
    def test_connection(self) -> dict[str, Any]:
        """Issue one cheap real request through the configured wire format."""
        base = {
            "profile_id": self.profile_id,
            "profile_name": self.profile_name,
            "provider_format": self.provider_format,
            "model_id": self.model_id,
            "api_base": self.api_base,
            "key_source": self.key_source,
            "proxy_applied": bool(self.proxy_url) and not getattr(self, "proxy_unsupported", False),
        }
        if not self.is_configured():
            return {**base, "ok": False, "error": "Profile 缺少可用的 API Key / 模型 / Base URL。"}
        t0 = time.monotonic()
        try:
            if self.provider_format == PROVIDER_FORMAT_ANTHROPIC:
                resp = self._complete_anthropic(
                    "connectivity_test",
                    "You are a connectivity probe. Reply with a JSON object containing ok=true.",
                    {"ping": "xterfusion connectivity test", "require_json": {"ok": True}},
                    ModelTier.FAST,
                )
            elif self.provider_format == PROVIDER_FORMAT_OPENAI_RESPONSES:
                resp = self._complete_openai_responses(
                    "connectivity_test",
                    "You are a connectivity probe. Reply with a JSON object containing ok=true.",
                    {"ping": "xterfusion connectivity test"},
                    ModelTier.FAST,
                )
            else:
                resp = self._complete_openai_chat(
                    "connectivity_test",
                    "You are a connectivity probe. Reply with a JSON object containing ok=true.",
                    {"ping": "xterfusion connectivity test"},
                    ModelTier.FAST,
                    max_tokens=512,
                )
        except Exception as exc:  # noqa: BLE001 - surface every failure to the UI
            return {
                **base,
                "ok": False,
                "latency_ms": max(1, int((time.monotonic() - t0) * 1000)),
                "error": str(exc)[:800],
            }
        return {
            **base,
            "ok": True,
            "latency_ms": resp.duration_ms,
            "model_name": resp.model_name,
            "tokens_in": resp.tokens_in,
            "tokens_out": resp.tokens_out,
            "cost_usd": resp.cost_usd,
            "response_preview": resp.content[:200],
            "reasoning_preview": resp.reasoning[:160],
        }

    # ------------------------------------------------------------ chat (text)
    def complete_text(
        self,
        role: str,
        system_prompt: str,
        messages: list[dict[str, str]],
        tier: ModelTier = ModelTier.STANDARD,
        *,
        budget_context: Any = None,
    ) -> LLMResponse:
        """Real natural-language completion for the Web Console chat tab."""
        _LLM_RETRY_CONTEXT.set(budget_context)
        if not self.is_configured():
            raise LLMTerminalError(
                f"LLM profile '{self.profile_name}' is not runnable "
                "(missing API key, model id, or base URL)."
            )
        self._throttle()
        try:
            if self.provider_format == PROVIDER_FORMAT_ANTHROPIC:
                return self._complete_anthropic_text(system_prompt, messages, tier)
            if self.provider_format == PROVIDER_FORMAT_OPENAI_RESPONSES:
                return self._complete_openai_responses_text(system_prompt, messages, tier)
            return self._complete_openai_chat_text(system_prompt, messages, tier)
        except LLMError:
            if self.fallback_provider is not None:
                return self.fallback_provider.complete_text(
                    role, system_prompt, messages, tier=tier, budget_context=budget_context
                )
            raise

    def _complete_openai_chat_text(
        self,
        system_prompt: str,
        messages: list[dict[str, str]],
        tier: ModelTier,
    ) -> LLMResponse:
        url = f"{self.api_base}/chat/completions"
        body: dict[str, Any] = {
            "model": self.model_id,
            "temperature": 0.3,
            "messages": [{"role": "system", "content": system_prompt}]
            + [
                {
                    "role": "assistant" if str(m.get("role")) == "assistant" else "user",
                    "content": str(m.get("content") or ""),
                }
                for m in messages
            ],
        }
        if self.thinking_mode == "enabled":
            body["reasoning_effort"] = self._effective_thinking_effort(tier)
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        t0 = time.monotonic()
        try:
            data = self._post_json(url, body, headers)
        except RuntimeError as exc:
            if not self._maybe_strip_optional(body, exc):
                raise
            data = self._post_json(url, body, headers)
        elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
        message = (data.get("choices") or [{}])[0].get("message") or {}
        content = str(message.get("content") or "")
        usage = data.get("usage") or {}
        tokens_in = int(usage.get("prompt_tokens") or usage.get("input_tokens") or 0)
        tokens_out = int(usage.get("completion_tokens") or usage.get("output_tokens") or 0)
        return LLMResponse(
            content=content,
            parsed_json=_extract_json_object(content),
            model_name=str(data.get("model") or self.model_id),
            tier=tier,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=self._cost(usage, tokens_in, tokens_out, tier),
            duration_ms=elapsed_ms,
            reasoning=str(message.get("reasoning") or message.get("reasoning_content") or ""),
            provider=f"profile:{self.provider_format}",
        )

    def _complete_openai_responses_text(
        self,
        system_prompt: str,
        messages: list[dict[str, str]],
        tier: ModelTier,
    ) -> LLMResponse:
        url = f"{self.api_base}/responses"
        body: dict[str, Any] = {
            "model": self.model_id,
            "input": [{"role": "system", "content": system_prompt}]
            + [
                {
                    "role": "assistant" if str(m.get("role")) == "assistant" else "user",
                    "content": str(m.get("content") or ""),
                }
                for m in messages
            ],
        }
        if self.thinking_mode == "enabled":
            body["reasoning"] = {"effort": self._effective_thinking_effort(tier)}
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        t0 = time.monotonic()
        try:
            data = self._post_json(url, body, headers)
        except RuntimeError as exc:
            if not self._maybe_strip_optional(body, exc):
                raise
            data = self._post_json(url, body, headers)
        elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
        content = str(data.get("output_text") or "")
        reasoning = ""
        if not content:
            parts: list[str] = []
            for item in data.get("output") or []:
                if not isinstance(item, dict):
                    continue
                for chunk in item.get("content") or []:
                    if isinstance(chunk, dict):
                        if chunk.get("type") == "output_text":
                            parts.append(str(chunk.get("text") or ""))
                        elif chunk.get("type") == "reasoning_text":
                            reasoning += str(chunk.get("text") or "")
            content = "\n".join(p for p in parts if p)
        usage = data.get("usage") or {}
        tokens_in = int(usage.get("input_tokens") or usage.get("prompt_tokens") or 0)
        tokens_out = int(usage.get("output_tokens") or usage.get("completion_tokens") or 0)
        return LLMResponse(
            content=content,
            parsed_json=_extract_json_object(content),
            model_name=str(data.get("model") or self.model_id),
            tier=tier,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=self._cost(usage, tokens_in, tokens_out, tier),
            duration_ms=elapsed_ms,
            reasoning=reasoning,
            provider=f"profile:{self.provider_format}",
        )

    def _complete_anthropic_text(
        self,
        system_prompt: str,
        messages: list[dict[str, str]],
        tier: ModelTier,
    ) -> LLMResponse:
        url = f"{self.api_base}/v1/messages"
        body: dict[str, Any] = {
            "model": self.model_id,
            "max_tokens": 4096,
            "temperature": 0.3,
            "system": system_prompt,
            "messages": [
                {
                    "role": "assistant" if str(m.get("role")) == "assistant" else "user",
                    "content": str(m.get("content") or ""),
                }
                for m in messages
            ],
        }
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
        }
        t0 = time.monotonic()
        try:
            data = self._post_json(url, body, headers)
        except RuntimeError as exc:
            if not self._maybe_strip_optional(body, exc):
                raise
            data = self._post_json(url, body, headers)
        elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
        text_parts = [
            str(b.get("text") or "")
            for b in data.get("content") or []
            if isinstance(b, dict) and b.get("type") == "text"
        ]
        reasoning_parts = [
            str(b.get("thinking") or "")
            for b in data.get("content") or []
            if isinstance(b, dict) and b.get("type") == "thinking"
        ]
        usage = data.get("usage") or {}
        tokens_in = int(usage.get("input_tokens") or 0)
        tokens_out = int(usage.get("output_tokens") or 0)
        content = "\n".join(p for p in text_parts if p).strip()
        return LLMResponse(
            content=content,
            parsed_json=_extract_json_object(content),
            model_name=str(data.get("model") or self.model_id),
            tier=tier,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=self._cost(usage, tokens_in, tokens_out, tier),
            duration_ms=elapsed_ms,
            reasoning="\n".join(reasoning_parts),
            provider=f"profile:{self.provider_format}",
        )
