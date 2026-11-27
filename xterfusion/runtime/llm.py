"""Pluggable LLM Provider layer: OpenAI-compatible HTTP client + deterministic offline engine."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
import time
from typing import Any
import urllib.request

from xterfusion.models import ModelTier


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


class LLMProvider:
    """Abstract provider interface with explicit ModelTier routing (§2.3 principle 8)."""

    def complete_json(
        self,
        role: str,
        system_prompt: str,
        user_payload: dict[str, Any],
        tier: ModelTier = ModelTier.STANDARD,
    ) -> LLMResponse:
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
    ) -> None:
        self.api_base = (api_base or os.environ.get("XTERFUSION_API_BASE", "")).rstrip("/")
        self.api_key = api_key or os.environ.get("XTERFUSION_API_KEY", "")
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
    ) -> LLMResponse:
        if not self.is_configured():
            raise RuntimeError(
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
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            data = json.loads(resp.read().decode("utf-8"))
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
    ) -> LLMResponse:
        if not self.is_configured():
            raise RuntimeError("AnthropicProvider requires ANTHROPIC_API_KEY.")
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
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            data = json.loads(resp.read().decode("utf-8"))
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
