"""Unit tests for the read-only side-question service (no network, no tools).

Pins the contract required by the runtime/Web integration:

* idempotent ``side_questions`` schema + ``(task_id, created_at)`` index;
* a bounded JSON context payload (snapshot capped, recent Q/A history included);
* strict read-only system prompt and answer truncation;
* persisted success/failure rows with redacted provider errors;
* optional budget-manager hooks on both the reserve and record paths;
* list/get/delete CRUD and "never write the exploration graph/evidence" safety.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import time
import unittest
from types import SimpleNamespace

from xterfusion.models import ModelTier
from xterfusion.runtime.side_questions import (
    SIDE_QUESTION_ROLE,
    SideQuestionService,
    ensure_side_questions_schema,
    redact_secrets,
)
from xterfusion.storage.db import StateStore


class _StubResponse:
    """Minimal stand-in for ``xterfusion.runtime.llm.LLMResponse``."""

    def __init__(
        self,
        content: str = "stub answer",
        tokens_in: int = 31,
        tokens_out: int = 17,
        cost_usd: float = 0.0004,
        duration_ms: int = 7,
    ) -> None:
        self.content = content
        self.tokens_in = tokens_in
        self.tokens_out = tokens_out
        self.cost_usd = cost_usd
        self.duration_ms = duration_ms


class _StubProvider:
    """Stub text provider capturing every ``complete_text`` call."""

    def __init__(
        self, error: Exception | None = None, fixed_content: str | None = None
    ) -> None:
        self.error = error
        self.fixed_content = fixed_content
        self.calls: list[dict] = []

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
                "role": role,
                "system_prompt": system_prompt,
                "messages": messages,
                "tier": tier,
                "budget_context": budget_context,
            }
        )
        if self.error is not None:
            raise self.error
        payload = json.loads(messages[0]["content"])
        content = (
            self.fixed_content
            if self.fixed_content is not None
            else f"answer to {payload['question']}"
        )
        return _StubResponse(content=content)

    def last_payload(self) -> dict:
        return json.loads(self.calls[-1]["messages"][0]["content"])


class _StubBudget:
    """Stub budget manager recording reserve/usage calls."""

    def __init__(self, allowed: bool = True, reason: str = "") -> None:
        self.allowed = allowed
        self.reason = reason
        self.reservations: list[dict] = []
        self.usages: list[dict] = []

    def reserve_llm_call(self, task_id: str, *, actor: str = "", harness: str = ""):
        self.reservations.append({"task_id": task_id, "actor": actor, "harness": harness})
        return SimpleNamespace(ok=self.allowed, reason=self.reason)

    def record_usage(self, task_id: str, category: str, actor: str, **kwargs):
        self.usages.append(
            {"task_id": task_id, "category": category, "actor": actor, **kwargs}
        )
        return "bdg_stub"


class TestSideQuestions(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = StateStore(self.root / "state.sqlite")
        self.provider = _StubProvider()
        self.budget = _StubBudget()
        self.service = SideQuestionService(
            self.store,
            self.provider,
            budget_manager=self.budget,
            max_context_chars=12000,
            max_answer_chars=8000,
        )

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    # ---------------------------------------------------------------- schema
    def test_schema_is_idempotent(self) -> None:
        ensure_side_questions_schema(self.store)
        ensure_side_questions_schema(self.store)
        columns = {
            row["name"] for row in self.store.fetchall("PRAGMA table_info(side_questions)")
        }
        self.assertEqual(
            columns,
            {
                "request_id",
                "task_id",
                "parent_kind",
                "question",
                "answer",
                "context_sha256",
                "tokens_in",
                "tokens_out",
                "cost_usd",
                "latency_ms",
                "status",
                "error",
                "created_at",
            },
        )
        index_names = {
            row["name"] for row in self.store.fetchall("PRAGMA index_list(side_questions)")
        }
        self.assertIn("idx_side_questions_task_created", index_names)

    # -------------------------------------------------------------- ask success
    def test_ask_success_returns_contract_and_persists(self) -> None:
        context = {"findings": ["finding-1"], "depth": 3}
        result = self.service.ask("task_demo", "What changed?", context=context)

        self.assertEqual(result["status"], "success")
        self.assertTrue(result["request_id"].startswith("sq_"))
        self.assertEqual(result["answer"], "answer to What changed?")
        self.assertEqual(result["tokens_in"], 31)
        self.assertEqual(result["tokens_out"], 17)
        self.assertEqual(result["cost_usd"], 0.0004)
        self.assertEqual(result["latency_ms"], 7)
        self.assertEqual(result["error"], "")

        row = self.service.get(result["request_id"])
        self.assertIsNotNone(row)
        assert row is not None
        self.assertEqual(row["task_id"], "task_demo")
        self.assertEqual(row["parent_kind"], "task")
        self.assertEqual(row["status"], "success")
        self.assertEqual(row["answer"], result["answer"])
        self.assertEqual(len(row["context_sha256"]), 64)

        call = self.provider.calls[0]
        self.assertEqual(call["role"], SIDE_QUESTION_ROLE)
        self.assertIn("no tools", call["system_prompt"].lower())
        self.assertIn("execute", call["system_prompt"].lower())
        self.assertEqual(len(call["messages"]), 1)
        self.assertEqual(call["messages"][0]["role"], "user")
        payload = json.loads(call["messages"][0]["content"])
        self.assertEqual(payload["task_id"], "task_demo")
        self.assertEqual(payload["question"], "What changed?")
        self.assertEqual(payload["context"], context)
        self.assertEqual(payload["history"], [])
        self.assertEqual(
            row["context_sha256"],
            hashlib.sha256(call["messages"][0]["content"].encode("utf-8")).hexdigest(),
        )

    def test_answer_is_truncated_to_cap(self) -> None:
        provider = _StubProvider(fixed_content="x" * 5000)
        service = SideQuestionService(
            self.store, provider, max_context_chars=4000, max_answer_chars=100
        )
        result = service.ask("task_long", "give me the long answer")
        self.assertEqual(result["status"], "success")
        self.assertEqual(len(result["answer"]), 100)
        self.assertLessEqual(len(result["answer"]), 100)
        row = service.get(result["request_id"])
        assert row is not None
        self.assertEqual(row["answer"], result["answer"])

    def test_recent_history_is_included_scoped_to_task(self) -> None:
        for question in ("q1", "q2", "q3"):
            self.service.ask("task_hist", question)
        self.service.ask("task_other", "unrelated question")

        result = self.service.ask("task_hist", "q4", history_limit=2)
        self.assertEqual(result["status"], "success")
        payload = self.provider.last_payload()
        self.assertEqual(len(payload["history"]), 2)
        self.assertEqual(
            [item["question"] for item in payload["history"]], ["q2", "q3"]
        )
        self.assertIn("answer to q3", payload["history"][-1]["answer"])

    def test_context_cannot_exceed_cap(self) -> None:
        provider = _StubProvider()
        service = SideQuestionService(
            self.store, provider, max_context_chars=400, max_answer_chars=1000
        )
        result = service.ask(
            "task_big",
            "Summarize the giant context",
            context={"blob": "A" * 200000, "keep": "value"},
        )
        self.assertEqual(result["status"], "success")
        payload_text = provider.calls[-1]["messages"][0]["content"]
        self.assertLessEqual(len(payload_text), 400)
        payload = json.loads(payload_text)  # still valid JSON
        self.assertEqual(payload["question"], "Summarize the giant context")
        self.assertIn("[truncated]", payload_text)

    # --------------------------------------------------------------- failures
    def test_provider_failure_recorded_with_redacted_error(self) -> None:
        self.provider.error = RuntimeError(
            "boom api_key=sk-live-SECRET and Authorization: Bearer abcdef12345678"
        )
        result = self.service.ask("task_fail", "will this work?")

        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["answer"], "")
        self.assertIn("failed", result["status"])
        self.assertIn("error", result)
        self.assertNotIn("sk-live-SECRET", result["error"])
        self.assertNotIn("abcdef12345678", result["error"])
        self.assertNotIn("Bearer abcdef", result["error"])
        self.assertIn("***", result["error"])

        row = self.service.get(result["request_id"])
        assert row is not None
        self.assertEqual(row["status"], "failed")
        self.assertNotIn("sk-live-SECRET", row["error"])
        self.assertEqual(len(row["context_sha256"]), 64)

    def test_empty_question_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.service.ask("task_x", "   ")
        self.assertEqual(self.provider.calls, [])

    def test_provider_timeout_returns_failed(self) -> None:
        class _SlowProvider(_StubProvider):
            def complete_text(
                self,
                role,
                system_prompt,
                messages,
                tier=ModelTier.STANDARD,
                *,
                budget_context=None,
            ):
                time.sleep(0.5)
                return super().complete_text(
                    role, system_prompt, messages, tier, budget_context=budget_context
                )

        service = SideQuestionService(
            self.store, _SlowProvider(), timeout_sec=0.05, max_answer_chars=100
        )
        result = service.ask("task_slow", "anything?")
        self.assertEqual(result["status"], "failed")
        self.assertIn("exceeded", result["error"])

    # ----------------------------------------------------------------- budget
    def test_budget_hooks_are_called(self) -> None:
        result = self.service.ask("task_budget", "budgeted?")
        self.assertEqual(result["status"], "success")

        self.assertEqual(len(self.budget.reservations), 1)
        reservation = self.budget.reservations[0]
        self.assertEqual(reservation["task_id"], "task_budget")
        self.assertEqual(reservation["actor"], SIDE_QUESTION_ROLE)
        self.assertEqual(reservation["harness"], "side_questions")

        self.assertEqual(len(self.budget.usages), 1)
        usage = self.budget.usages[0]
        self.assertEqual(usage["task_id"], "task_budget")
        self.assertEqual(usage["category"], "side_question")
        self.assertEqual(usage["tokens_in"], 31)
        self.assertEqual(usage["tokens_out"], 17)
        self.assertEqual(usage["cost_usd"], 0.0004)
        self.assertEqual(usage["duration_ms"], 7)
        self.assertFalse(usage["count_llm_call"])
        self.assertEqual(usage["metadata"]["request_id"], result["request_id"])

    def test_denied_budget_skips_provider_and_records_failure(self) -> None:
        provider = _StubProvider()
        budget = _StubBudget(allowed=False, reason="max_llm_calls reached")
        service = SideQuestionService(self.store, provider, budget_manager=budget)
        result = service.ask("task_denied", "blocked?")
        self.assertEqual(result["status"], "failed")
        self.assertIn("budget_exhausted", result["error"])
        self.assertEqual(provider.calls, [])
        row = service.get(result["request_id"])
        assert row is not None
        self.assertEqual(row["status"], "failed")

    # ------------------------------------------------------------------- CRUD
    def test_list_get_delete(self) -> None:
        first = self.service.ask("task_a", "first")
        second = self.service.ask("task_a", "second")
        other = self.service.ask("task_b", "other task")

        rows = self.service.list("task_a")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["request_id"], second["request_id"])
        self.assertEqual(rows[1]["request_id"], first["request_id"])

        self.assertEqual(len(self.service.list("task_a", limit=1)), 1)
        self.assertGreaterEqual(len(self.service.list(limit=10)), 3)
        self.assertEqual(len(self.service.list("missing_task")), 0)

        self.assertIsNotNone(self.service.get(first["request_id"]))
        self.assertIsNone(self.service.get("sq_missing"))
        self.assertIsNotNone(self.service.get(other["request_id"]))

        self.assertTrue(self.service.delete(first["request_id"]))
        self.assertIsNone(self.service.get(first["request_id"]))
        self.assertFalse(self.service.delete(first["request_id"]))

    # ----------------------------------------------------------------- safety
    def test_never_writes_exploration_graph_or_evidence(self) -> None:
        tracked = ("exploration_nodes", "exploration_edges", "anchors", "evidence", "actions")

        def counts() -> dict[str, int]:
            return {
                table: int(self.store.fetchone(f"SELECT COUNT(*) AS n FROM {table}")["n"])
                for table in tracked
            }

        before = counts()
        self.service.ask(
            "task_safe",
            "anything?",
            context={"findings": [], "note": "read-only"},
        )
        self.assertEqual(before, counts())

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
