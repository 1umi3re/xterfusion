"""Unified harness-facing view of the active XterFusion LLM profile.

The Web Console / ``llm_profiles`` table is the single source of truth for the
runtime model.  External harnesses (pi/dsh/claude) must not read their own
private key files or hard-code context/output limits; they receive a
``HarnessModelBinding`` and translate it into their native configuration.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from xterfusion.runtime.llm import normalize_provider_format

MIN_CONTEXT_WINDOW = 128_000

# USD per million tokens.  These are the official ZenMux catalog values for
# the currently configured profile; unknown models keep cost_source=unknown
# instead of pretending the price is zero.
MODEL_COST_REGISTRY: dict[str, tuple[float, float, float, float]] = {
    "deepseek/deepseek-v4.1-flash": (0.075, 0.3, 0.0015, 0.0),
}


@dataclass(frozen=True)
class HarnessModelBinding:
    """Provider/model/key/limits resolved from one active LLM profile."""

    profile_id: str = ""
    provider_format: str = "openai"
    model_id: str = ""
    base_url: str = ""
    api_key: str = field(default="", repr=False)
    key_source: str = ""
    context_window: int = MIN_CONTEXT_WINDOW
    max_output_tokens: int | None = None
    thinking_mode: str = ""
    thinking_effort: str = ""
    cost_input_per_million: float = 0.0
    cost_output_per_million: float = 0.0
    cost_cache_read_per_million: float = 0.0
    cost_cache_write_per_million: float = 0.0
    cost_source: str = "unknown"

    @property
    def has_credentials(self) -> bool:
        return bool(self.api_key and self.model_id and self.base_url)

    @property
    def is_anthropic(self) -> bool:
        return self.provider_format == "anthropic"

    @property
    def is_openai(self) -> bool:
        return self.provider_format == "openai"

    def public_dict(self) -> dict[str, Any]:
        """Safe for logs/API: never include the secret."""
        return {
            "profile_id": self.profile_id,
            "provider_format": self.provider_format,
            "model_id": self.model_id,
            "base_url": self.base_url,
            "key_source": self.key_source,
            "has_api_key": bool(self.api_key),
            "context_window": self.context_window,
            "max_output_tokens": self.max_output_tokens,
            "thinking_mode": self.thinking_mode,
            "thinking_effort": self.thinking_effort,
            "cost_input_per_million": self.cost_input_per_million,
            "cost_output_per_million": self.cost_output_per_million,
            "cost_cache_read_per_million": self.cost_cache_read_per_million,
            "cost_cache_write_per_million": self.cost_cache_write_per_million,
            "cost_source": self.cost_source,
        }

    @classmethod
    def from_profile_row(
        cls,
        row: dict[str, Any],
        api_key: str = "",
        key_source: str = "",
    ) -> "HarnessModelBinding":
        raw_context = row.get("context_window_k")
        try:
            context_k = float(raw_context or 0)
        except (TypeError, ValueError):
            context_k = 0.0
        # The user-facing convention is "at least 128k context by default";
        # profiles may advertise a larger context, never a smaller effective
        # harness window than that floor.
        context_window = max(MIN_CONTEXT_WINDOW, int(context_k * 1000))
        raw_max_out = row.get("max_output_tokens")
        try:
            max_output = int(raw_max_out) if raw_max_out not in (None, "", 0) else None
        except (TypeError, ValueError):
            max_output = None
        if max_output is not None and max_output <= 0:
            max_output = None
        model_id = str(row.get("model_id") or "").strip()
        cost_input = float(row.get("cost_input_per_million") or 0)
        cost_output = float(row.get("cost_output_per_million") or 0)
        cost_cache_read = float(row.get("cost_cache_read_per_million") or 0)
        cost_cache_write = float(row.get("cost_cache_write_per_million") or 0)
        cost_source = "profile" if any(
            (cost_input, cost_output, cost_cache_read, cost_cache_write)
        ) else "unknown"
        registry = MODEL_COST_REGISTRY.get(model_id)
        if registry and cost_source == "unknown":
            cost_input, cost_output, cost_cache_read, cost_cache_write = registry
            cost_source = "model_catalog"
        return cls(
            profile_id=str(row.get("profile_id") or ""),
            provider_format=normalize_provider_format(row.get("provider_format")),
            model_id=model_id,
            base_url=str(row.get("base_url") or "").strip().rstrip("/"),
            api_key=str(api_key or "").strip(),
            key_source=str(key_source or ""),
            context_window=context_window,
            max_output_tokens=max_output,
            thinking_mode=str(row.get("thinking_mode") or ""),
            thinking_effort=str(row.get("thinking_effort") or ""),
            cost_input_per_million=cost_input,
            cost_output_per_million=cost_output,
            cost_cache_read_per_million=cost_cache_read,
            cost_cache_write_per_million=cost_cache_write,
            cost_source=cost_source,
        )
