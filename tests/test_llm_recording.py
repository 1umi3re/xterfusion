"""Unit tests for per-call LLM recording (no network).

Pins the contract required by the runtime/Web integration:

* idempotent ``llm_calls`` schema + indexes;
* bodies OFF by default (SHA-256 fingerprints only), bodies ON = redacted+cap;
* list filters, aggregate stats window, retention prune;
* ``wrap_provider`` records success and exception calls, returns the original
  response object unchanged, forwards attributes, and preserves default tiering.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from xterfusion.models import ModelTier
from xterfusion.runtime.llm_recording import (
    LLMRecorder,
    ensure_llm_calls_schema,
    redact_secrets,
)
from xterfusion.storage.db import StateStore


class _StubResponse:
    """Minimal stand-in for ``xterfusion.runtime.llm.LLMResponse``."""

    def __init__(
        self,
        content: str = "stub content",
        tokens_in: int = 12,
        tokens_out: int = 6,
        cost_usd: float = 0.0005,
        duration_ms: int = 9,
        model_name: str = "stub-model",
    ) -> None:
        self.content = content
        self.tokens_in = tokens_in
        self.tokens_out = tokens_out
        self.cost_usd = cost_usd
        self.duration_ms = duration_ms
        self.model_name = model_name
        self.reasoning = ""


class _StubProvider:
    """Stub LLM provider that always returns the same response object."""

    profile_name = "stub-profile"
    model_id = "stub-model"

    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.calls: list[dict] = []
        self.response = _StubResponse()
        self.configured = True

    def is_configured(self) -> bool:
        return self.configured

    def complete_text(
        self,
        role: str,
        system_prompt: str,
        messages: list[dict[str, str]],
        tier: ModelTier = ModelTier.STANDARD,
        *,
        budget_context=None,
    ) -> _StubResponse:
        self.calls.append(
            {
                "method": "complete_text",
                "role": role,
                "system_prompt": system_prompt,
                "messages": messages,
                "tier": tier,
                "budget_context": budget_context,
            }
        )
        if self.error is not None:
            raise self.error
        return self.response

    def complete_json(
        self,
        role: str,
        system_prompt: str,
        user_payload: dict,
        tier: ModelTier = ModelTier.STANDARD,
        *,
        budget_context=None,
    ) -> _StubResponse:
        self.calls.append(
            {
                "method": "complete_json",
                "role": role,
                "system_prompt": system_prompt,
                "user_payload": user_payload,
                "tier": tier,
                "budget_context": budget_context,
            }
        )
        if self.error is not None:
            raise self.error
        return self.response


class TestLLMRecording(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.recorder = LLMRecorder(self.store)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    # ---------------------------------------------------------------- schema
    def test_schema_is_idempotent(self) -> None:
        ensure_llm_calls_schema(self.store)
        ensure_llm_calls_schema(self.store)
        columns = {
            row["name"] for row in self.store.fetchall("PRAGMA table_info(llm_calls)")
        }
        self.assertEqual(
            columns,
            {
                "call_id",
                "task_id",
                "role",
                "provider",
                "model",
                "tier",
                "tokens_in",
                "tokens_out",
                "cost_usd",
                "latency_ms",
                "status",
                "error",
                "request_sha256",
                "response_sha256",
                "request_body",
                "response_body",
                "created_at",
            },
        )
        index_names = {
            row["name"] for row in self.store.fetchall("PRAGMA index_list(llm_calls)")
        }
        self.assertIn("idx_llm_calls_task_created", index_names)
        self.assertIn("idx_llm_calls_status_created", index_names)
        self.assertIn("idx_llm_calls_provider_created", index_names)

    # ----------------------------------------------------------- bodies off
    def test_bodies_off_by_default_hashes_only(self) -> None:
        request = {"messages": [{"role": "user", "content": "hello"}], "temperature": 0.3}
        response = {"content": "hi", "usage": {"prompt_tokens": 3}}
        call_id = self.recorder.record(
            provider="openai",
            model="gpt-test",
            role="chat",
            task_id="task_1",
            tier=ModelTier.STANDARD,
            tokens_in=3,
            tokens_out=2,
            cost_usd=0.0001,
            latency_ms=11,
            request=request,
            response=response,
        )
        self.assertTrue(call_id.startswith("llm_"))
        row = self.recorder.get(call_id)
        assert row is not None
        self.assertEqual(row["request_body"], "")
        self.assertEqual(row["response_body"], "")
        expected_request_sha = hashlib.sha256(
            json.dumps(request, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()
        expected_response_sha = hashlib.sha256(
            json.dumps(response, ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()
        self.assertEqual(row["request_sha256"], expected_request_sha)
        self.assertEqual(row["response_sha256"], expected_response_sha)
        self.assertEqual(row["status"], "success")
        self.assertEqual(row["tier"], "standard")
        self.assertEqual(row["role"], "chat")
        self.assertEqual(row["provider"], "openai")
        self.assertEqual(row["model"], "gpt-test")
        self.assertEqual(row["tokens_in"], 3)
        self.assertEqual(row["tokens_out"], 2)
        self.assertEqual(row["latency_ms"], 11)
        self.assertEqual(row["error"], "")
        self.assertIsNone(self.recorder.get("llm_missing"))

    # ------------------------------------------------------------ bodies on
    def test_bodies_on_redacted(self) -> None:
        recorder = LLMRecorder(self.store, capture_bodies=True, body_cap_chars=5000)
        request = {
            "api_key": "sk-live-SECRETKEY123456",
            "authorization": "Bearer abcdef1234567890",
            "password": "hunter2",
            "nested": {"token": "tok-123456789", "safe": "visible"},
            "messages": [{"role": "user", "content": "hello there"}],
            "tokens_in": 3,
            "prompt_tokens": 7,
        }
        call_id = recorder.record(
            provider="p",
            role="chat",
            request=request,
            response={"content": "response text"},
        )
        row = recorder.get(call_id)
        assert row is not None
        body = row["request_body"]
        self.assertLessEqual(len(body), 5000)
        for secret in (
            "sk-live-SECRETKEY123456",
            "abcdef1234567890",
            "hunter2",
            "tok-123456789",
        ):
            self.assertNotIn(secret, body)
        self.assertIn("***", body)
        # Token *accounting* keys must not be mistaken for credentials.
        decoded = json.loads(body)
        self.assertEqual(decoded["tokens_in"], 3)
        self.assertEqual(decoded["prompt_tokens"], 7)
        self.assertEqual(decoded["nested"]["safe"], "visible")
        self.assertEqual(row["response_body"], json.dumps(
            {"content": "response text"}, ensure_ascii=False, sort_keys=True
        ))

    def test_bodies_on_are_capped(self) -> None:
        recorder = LLMRecorder(self.store, capture_bodies=True, body_cap_chars=120)
        call_id = recorder.record(
            provider="p",
            request={"messages": [{"content": "F" * 2000}]},
            response={"content": "G" * 2000},
        )
        row = recorder.get(call_id)
        assert row is not None
        self.assertLessEqual(len(row["request_body"]), 120)
        self.assertLessEqual(len(row["response_body"]), 120)
        self.assertIn("truncated", row["request_body"])

    def test_record_redacts_error(self) -> None:
        call_id = self.recorder.record(
            provider="p", status="failed", error="upstream failed token=supersecret123"
        )
        row = self.recorder.get(call_id)
        assert row is not None
        self.assertEqual(row["status"], "failed")
        self.assertNotIn("supersecret123", row["error"])
        self.assertIn("***", row["error"])

    # --------------------------------------------------------- list + stats
    def test_list_filters_and_stats(self) -> None:
        recorder = self.recorder
        recorder.record(
            provider="p1", role="chat", task_id="t1", tokens_in=10, tokens_out=5,
            cost_usd=0.001, latency_ms=10, status="success",
        )
        recorder.record(
            provider="p1", role="chat", task_id="t1", tokens_in=20, tokens_out=10,
            cost_usd=0.002, latency_ms=20, status="success",
        )
        recorder.record(
            provider="p2", role="planner", task_id="t2", status="failed",
            error="timeout", latency_ms=0,
        )
        old_call = recorder.record(provider="p2", role="worker", task_id="t3", status="success")
        old_created = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
        self.store.execute(
            "UPDATE llm_calls SET created_at = ? WHERE call_id = ?",
            (old_created, old_call),
        )

        self.assertEqual(len(recorder.list(task_id="t1")), 2)
        self.assertEqual(len(recorder.list(task_id="t1", status="success")), 2)
        self.assertEqual(len(recorder.list(task_id="t1", status="failed")), 0)
        self.assertEqual(len(recorder.list(provider="p2")), 2)
        self.assertEqual(len(recorder.list(provider="p1", status="success")), 2)
        self.assertEqual(len(recorder.list()), 4)
        self.assertEqual(len(recorder.list(limit=1)), 1)

        stats = recorder.stats(days=7)
        self.assertEqual(stats["total_calls"], 3)
        self.assertEqual(stats["success_calls"], 2)
        self.assertEqual(stats["failed_calls"], 1)
        self.assertEqual(stats["tokens_in"], 30)
        self.assertEqual(stats["tokens_out"], 15)
        self.assertAlmostEqual(stats["cost_usd"], 0.003, places=8)
        self.assertEqual(stats["avg_latency_ms"], 10.0)
        self.assertEqual(stats["providers"], {"p1": 2, "p2": 1})
        self.assertEqual(stats["roles"], {"chat": 2, "planner": 1})

        all_time = recorder.stats(days=0)
        self.assertEqual(all_time["total_calls"], 4)

    # ----------------------------------------------------------------- prune
    def test_prune_respects_retention(self) -> None:
        recorder = LLMRecorder(self.store, retention_days=1)
        fresh = recorder.record(provider="p", status="success")
        stale = recorder.record(provider="p", status="success")
        old_created = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
        self.store.execute(
            "UPDATE llm_calls SET created_at = ? WHERE call_id = ?",
            (old_created, stale),
        )

        self.assertEqual(recorder.prune(), 1)
        self.assertIsNone(recorder.get(stale))
        self.assertIsNotNone(recorder.get(fresh))
        self.assertEqual(recorder.prune(), 0)

    def test_prune_disabled_when_retention_zero(self) -> None:
        recorder = LLMRecorder(self.store, retention_days=0)
        call_id = recorder.record(provider="p", status="success")
        old_created = (datetime.now(timezone.utc) - timedelta(days=999)).isoformat()
        self.store.execute(
            "UPDATE llm_calls SET created_at = ? WHERE call_id = ?",
            (old_created, call_id),
        )
        self.assertEqual(recorder.prune(), 0)
        self.assertIsNotNone(recorder.get(call_id))

    # ---------------------------------------------------------- wrap success
    def test_wrap_provider_success_passthrough_and_record(self) -> None:
        recorder = LLMRecorder(self.store, capture_bodies=True)
        provider = _StubProvider()
        proxy = recorder.wrap_provider(provider, task_id="task_wrap")

        self.assertTrue(proxy.is_configured())  # attribute delegation
        self.assertIs(proxy.wrapped, provider)
        self.assertEqual(proxy.model_id, "stub-model")

        response = proxy.complete_text(
            role="chat",
            system_prompt="be helpful",
            messages=[{"role": "user", "content": "hi"}],
            tier=ModelTier.FAST,
        )
        self.assertIs(response, provider.response)
        self.assertEqual(response.content, "stub content")
        self.assertEqual(response.tokens_in, 12)
        self.assertEqual(provider.calls[-1]["tier"], ModelTier.FAST)

        rows = recorder.list(task_id="task_wrap")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["status"], "success")
        self.assertEqual(row["role"], "chat")
        self.assertEqual(row["provider"], "stub-profile")
        self.assertEqual(row["model"], "stub-model")
        self.assertEqual(row["tier"], "fast")
        self.assertEqual(row["tokens_in"], 12)
        self.assertEqual(row["tokens_out"], 6)
        self.assertEqual(row["latency_ms"], 9)
        self.assertIn("be helpful", row["request_body"])
        self.assertIn("stub content", row["response_body"])

        # ``complete_json`` is recorded too and keeps its payload.
        response2 = proxy.complete_json(
            role="planner", system_prompt="plan", user_payload={"goal": "map"}
        )
        self.assertIs(response2, provider.response)
        self.assertEqual(provider.calls[-1]["tier"], ModelTier.STANDARD)  # default untouched
        rows = recorder.list(task_id="task_wrap")
        self.assertEqual(len(rows), 2)
        json_row = next(r for r in rows if r["role"] == "planner")
        self.assertIn("user_payload", json_row["request_body"])

    # ---------------------------------------------------------- wrap failure
    def test_wrap_provider_failure_records_and_reraises(self) -> None:
        recorder = LLMRecorder(self.store, capture_bodies=True)
        provider = _StubProvider(
            error=ValueError("upstream failed token=supersecret123 refused")
        )
        proxy = recorder.wrap_provider(provider, task_id="task_fail")

        with self.assertRaisesRegex(ValueError, "upstream failed"):
            proxy.complete_text(
                role="chat", system_prompt="sys", messages=[{"role": "user", "content": "x"}]
            )

        rows = recorder.list(task_id="task_fail")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["status"], "failed")
        self.assertIn("ValueError", row["error"])
        self.assertNotIn("supersecret123", row["error"])
        self.assertIn("***", row["error"])
        self.assertEqual(len(row["request_sha256"]), 64)
        self.assertEqual(row["response_sha256"], "")
        self.assertNotIn("supersecret123", row["request_body"])

    def test_redact_secrets_helper(self) -> None:
        scrubbed = redact_secrets(
            "password=hunter2 api_key=sk-live-SECRET Authorization: Bearer abcdef12345678"
        )
        self.assertNotIn("hunter2", scrubbed)
        self.assertNotIn("sk-live-SECRET", scrubbed)
        self.assertNotIn("abcdef12345678", scrubbed)
        self.assertIn("***", scrubbed)


if __name__ == "__main__":
    unittest.main()
