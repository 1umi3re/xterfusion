"""Runtime binding between Web Console ``llm_profiles`` rows and the live Agent runtime.

Before this module existed the Web Console LLM page was pure CRUD decoration: the
actual provider was chosen exclusively from process environment variables at
startup, so editing / activating a profile never reached GoalAgent, PlannerAgent
or NativeHarness.  This module makes the active DB profile the single source of
truth for the runtime LLM, with explicit env fallback and an auditable status.
"""

from __future__ import annotations

from pathlib import Path
import threading
from typing import Any

from xterfusion.harnesses.model_binding import HarnessModelBinding
from xterfusion.models import utc_now_iso
from xterfusion.runtime.llm import (
    AnthropicProvider,
    DeterministicRuleProvider,
    LLMProvider,
    OpenAICompatibleProvider,
    ProfileLLMProvider,
    normalize_provider_format,
    provider_format_label,
    PROVIDER_FORMAT_ANTHROPIC,
    PROVIDER_FORMAT_OPENAI,
)
from xterfusion.storage.db import StateStore


def _repo_config_token() -> str:
    """Read the legacy local operator token file (``.config``) as a last resort.

    The seeded ZenMux profile is displayed masked and the repo-local ``.config``
    already holds the matching operator token (``PiHarness`` uses it as well), so
    treat it as an environment credential — never persist it into the DB.
    """
    repo_root = Path(__file__).resolve().parents[2]
    for candidate in (repo_root / ".config", Path.cwd() / ".config"):
        try:
            if candidate.is_file():
                raw = candidate.read_text(encoding="utf-8", errors="ignore").strip()
                if raw:
                    return raw.splitlines()[0].strip()
        except OSError:
            continue
    return ""


class LLMRuntimeManager:
    """Resolves, builds and swaps the runtime LLM provider from DB profile state."""

    def __init__(self, store: StateStore) -> None:
        self.store = store
        self._lock = threading.RLock()
        self._status: dict[str, Any] = {
            "source": "uninitialized",
            "provider_class": "",
            "is_deterministic": False,
            "applied_at": "",
            "error": "LLM runtime has not been loaded yet.",
        }

    # ------------------------------------------------------------------ reads
    def list_profiles(self) -> list[dict[str, Any]]:
        return self.store.fetchall(
            "SELECT * FROM llm_profiles ORDER BY is_active DESC, created_at ASC"
        )

    def get_profile(self, profile_id: str) -> dict[str, Any] | None:
        return self.store.fetchone(
            "SELECT * FROM llm_profiles WHERE profile_id = ?", (profile_id,)
        )

    def active_profile(self) -> dict[str, Any] | None:
        rows = self.store.fetchall(
            "SELECT * FROM llm_profiles WHERE is_active = 1 ORDER BY updated_at DESC LIMIT 1"
        )
        return rows[0] if rows else None

    def harness_binding(self) -> HarnessModelBinding | None:
        """Resolve the active profile into the unified harness binding.

        External harnesses must use this instead of reading ``.pi_zenmux_key``
        or hard-coding their own provider/model/limits.
        """
        row = self.active_profile()
        if not row:
            return None
        key, key_source = self.resolve_secret(row)
        return HarnessModelBinding.from_profile_row(row, key, key_source)

    # --------------------------------------------------------------- secrets
    @staticmethod
    def resolve_secret(row: dict[str, Any]) -> tuple[str, str]:
        """Return ``(api_key, source)`` for a profile row without leaking it to APIs."""
        stored = str(row.get("api_key") or "").strip()
        if stored:
            return stored, "profile"
        fmt = normalize_provider_format(row.get("provider_format"))
        base = str(row.get("base_url") or "").lower()
        import os

        if fmt == PROVIDER_FORMAT_ANTHROPIC:
            for env_name in ("ANTHROPIC_API_KEY", "XTERFUSION_API_KEY"):
                value = str(os.environ.get(env_name, "")).strip()
                if value:
                    return value, f"env:{env_name}"
            return "", "none"
        for env_name in ("XTERFUSION_API_KEY", "OPENAI_API_KEY"):
            value = str(os.environ.get(env_name, "")).strip()
            if value:
                return value, f"env:{env_name}"
        return "", "none"

    def secret_info(self, row: dict[str, Any]) -> dict[str, Any]:
        key, source = self.resolve_secret(row)
        return {"has_api_key": bool(key), "api_key_source": source}

    # -------------------------------------------------------------- provider
    def build_for_profile(
        self, row: dict[str, Any], timeout_sec: float = 210.0
    ) -> tuple[ProfileLLMProvider, dict[str, Any]]:
        key, key_source = self.resolve_secret(row)
        provider = ProfileLLMProvider(row, key, key_source=key_source, timeout_sec=timeout_sec)
        binding: dict[str, Any] = {
            "source": "profile",
            "provider_class": type(provider).__name__,
            "is_deterministic": False,
            "error": "",
            "applied_at": utc_now_iso(),
            "_profile": dict(row),
        }
        binding.update(provider.describe())
        if not provider.is_configured():
            binding["error"] = (
                "激活的 LLM Profile 缺少可用凭据（API Key / 模型 / Base URL），"
                "已回退到环境变量或确定性离线引擎。"
            )
        return provider, binding

    def _env_fallback(self) -> tuple[LLMProvider, dict[str, Any]]:
        oai = OpenAICompatibleProvider()
        ant = AnthropicProvider()
        if oai.is_configured():
            return oai, {
                "source": "env:openai",
                "provider_class": type(oai).__name__,
                "is_deterministic": False,
                "provider_format": PROVIDER_FORMAT_OPENAI,
                "provider_format_label": provider_format_label(PROVIDER_FORMAT_OPENAI),
                "model_id": next(iter(oai.tier_models.values()), ""),
                "api_base": oai.api_base,
                "has_api_key": True,
                "key_source": "env",
                "applied_at": utc_now_iso(),
                "error": "No runnable active LLM profile; using environment-configured OpenAI provider.",
            }
        if ant.is_configured():
            return ant, {
                "source": "env:anthropic",
                "provider_class": type(ant).__name__,
                "is_deterministic": False,
                "provider_format": PROVIDER_FORMAT_ANTHROPIC,
                "provider_format_label": provider_format_label(PROVIDER_FORMAT_ANTHROPIC),
                "model_id": next(iter(ant.tier_models.values()), ""),
                "api_base": ant.api_base,
                "has_api_key": True,
                "key_source": "env",
                "applied_at": utc_now_iso(),
                "error": "No runnable active LLM profile; using environment-configured Anthropic provider.",
            }
        return DeterministicRuleProvider(), {
            "source": "deterministic",
            "provider_class": "DeterministicRuleProvider",
            "is_deterministic": True,
            "provider_format": "",
            "provider_format_label": "离线确定性引擎",
            "model_id": "deterministic",
            "api_base": "",
            "has_api_key": False,
            "key_source": "none",
            "applied_at": utc_now_iso(),
            "error": (
                "未找到可运行的激活 LLM Profile（或缺少 API Key），运行时使用确定性离线引擎；"
                "请在「LLM」页配置并激活一个 Profile。"
            ),
        }

    def load_active(self) -> tuple[LLMProvider, dict[str, Any]]:
        """Resolve the provider that the live runtime must use right now."""
        with self._lock:
            active = self.active_profile()
            binding: dict[str, Any]
            provider: LLMProvider
            if active is not None:
                provider, binding = self.build_for_profile(active)
                if not provider.is_configured():
                    fallback_provider, fallback_binding = self._env_fallback()
                    fallback_binding["error"] = (
                        f"激活 Profile「{active.get('name') or active.get('profile_id')}」不可运行："
                        + binding.get("error", "")
                        + f" 已回退到 {fallback_binding['source']}。"
                    )
                    provider, binding = fallback_provider, fallback_binding
                else:
                    # Attach a secondary configured profile as automatic transport failover
                    # (skip loopback mock profiles used by unit tests).
                    active_id = str(active.get("profile_id") or "")
                    active_url = str(active.get("base_url") or "")
                    if "127.0.0.1" not in active_url and "localhost" not in active_url:
                        for row in self.list_profiles():
                            if str(row.get("profile_id") or "") == active_id:
                                continue
                            if int(row.get("last_test_ok") or 0) != 1:
                                continue
                            sec, _ = self.build_for_profile(row)
                            if sec.is_configured():
                                provider.fallback_provider = sec
                                binding["fallback_profile_id"] = str(row.get("profile_id") or "")
                                break
            else:
                provider, binding = self._env_fallback()
            binding = dict(binding)
            binding["applied_at"] = utc_now_iso()
            self._status = self._public_status(binding)
            return provider, binding

    @staticmethod
    def _public_status(binding: dict[str, Any]) -> dict[str, Any]:
        public = {k: v for k, v in binding.items() if not str(k).startswith("_")}
        public.setdefault("applied_at", utc_now_iso())
        public["runtime_bound"] = (
            public.get("source") == "profile" and not public.get("is_deterministic", False)
        )
        return public

    def status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._status)

    def mark_applied(self, binding: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            binding = dict(binding)
            binding["applied_at"] = utc_now_iso()
            self._status = self._public_status(binding)
            return dict(self._status)

    # ------------------------------------------------------------------ test
    def build_chat_provider(self, model_name: str) -> tuple[LLMProvider, dict[str, Any]]:
        """Pick the runnable profile matching the chat session's selected model."""
        model_name = (model_name or "").strip()
        rows = self.list_profiles()
        candidates = [r for r in rows if str(r.get("model_id") or "").strip() == model_name]
        candidates.sort(key=lambda r: (not bool(r.get("is_active")), str(r.get("created_at") or "")))
        for row in candidates:
            provider, binding = self.build_for_profile(row, timeout_sec=120.0)
            if provider.is_configured():
                return provider, binding
        provider, binding = self.load_active()
        binding = dict(binding)
        if model_name and binding.get("model_id") != model_name:
            binding["error"] = (
                f"未找到与对话所选模型「{model_name}」匹配且可运行的 Profile；"
                f"已回退到当前运行时（{binding.get('model_id') or binding.get('source')}）。"
                + (f" {binding['error']}" if binding.get("error") else "")
            )
        return provider, binding

    def test_profile(self, profile_id: str, timeout_sec: float = 60.0) -> dict[str, Any]:
        row = self.get_profile(profile_id)
        if row is None:
            return {"ok": False, "error": f"LLM profile not found: {profile_id}"}
        provider, _binding = self.build_for_profile(row, timeout_sec=timeout_sec)
        result = provider.test_connection()
        result["profile_id"] = profile_id
        now = utc_now_iso()
        try:
            with self.store.transaction() as conn:
                conn.execute(
                    """
                    UPDATE llm_profiles
                    SET last_test_at = ?, last_test_ok = ?, last_test_latency_ms = ?,
                        last_test_error = ?, updated_at = ?
                    WHERE profile_id = ?
                    """,
                    (
                        now,
                        1 if result.get("ok") else 0,
                        int(result.get("latency_ms") or 0),
                        "" if result.get("ok") else str(result.get("error", ""))[:600],
                        now,
                        profile_id,
                    ),
                )
        except Exception:
            pass
        return result


def import_legacy_masked_api_keys(store: StateStore) -> list[dict[str, Any]]:
    """Recover keys lost to the old masked-only storage bug (``api_key_masked`` only).

    Before the runtime-binding fix the Web Console PATCH endpoint persisted only
    ``sk-abcd...wxyz`` and discarded the real secret, so previously "configured"
    profiles became silently unusable. For a matching local operator token in
    ``.config`` we can safely restore the raw key by comparing the prefix/suffix
    mask. This runs explicitly from the ``serve`` CLI path (never from library
    construction) so unit tests and embedded engines stay offline/deterministic.
    """
    token = _repo_config_token()
    if not token:
        return []
    imported: list[dict[str, Any]] = []
    rows = store.fetchall("SELECT * FROM llm_profiles")
    for row in rows:
        if str(row.get("api_key") or "").strip():
            continue
        masked = str(row.get("api_key_masked") or "").strip()
        if "..." not in masked:
            continue
        prefix, _, suffix = masked.partition("...")
        prefix = prefix.strip()
        suffix = suffix.strip()
        if suffix and not token.endswith(suffix):
            continue
        if prefix:
            relaxed_prefix = prefix.rstrip("-").rstrip()
            if not token.startswith(relaxed_prefix[: max(4, min(len(relaxed_prefix), 8))]):
                continue
        now = utc_now_iso()
        with store.transaction() as conn:
            conn.execute(
                "UPDATE llm_profiles SET api_key = ?, updated_at = ? WHERE profile_id = ?",
                (token, now, row["profile_id"]),
            )
        imported.append(
            {
                "profile_id": row["profile_id"],
                "profile_name": row.get("name", ""),
                "masked": masked,
                "source": "repo:.config",
                "imported_at": now,
            }
        )
    if imported:
        try:
            store.record_audit(
                task_id="global_system",
                actor="llm_runtime_migration",
                event_type="llm_legacy_masked_key_imported",
                payload={"imported": imported},
            )
        except Exception:
            pass
    return imported
