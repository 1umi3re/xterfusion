"""Grounded real-LLM chat service backing the Web Console "对话" tab.

The previous implementation returned a templated, non-LLM reply derived from
dashboard counters, and the Agent/Model selectors only changed labels on the
session row. This service performs real provider calls with a live system
context, persists thinking + token/cost/latency metadata, and records an audited
chat LLM call for every turn.
"""

from __future__ import annotations

import json
from typing import Any, Callable

from xterfusion.models import ModelTier, new_id, utc_now_iso
from xterfusion.runtime.agent_config import AgentConfigService
from xterfusion.runtime.llm_runtime import LLMRuntimeManager
from xterfusion.storage.db import StateStore


CHAT_SYSTEM_SUFFIX = """你是 XterFusion Web 控制台的实时安全态势分析助手。
工作规则：
1. 只能基于下方 runtime_context 中的真实数据回答；不要编造资产、漏洞、证据或任务状态。
2. 你不能直接执行命令/工具、不能修改 Scope 或审批规则；如需行动，明确建议操作员在「任务」页新建任务、发送转向提示或提交审批。
3. 回答使用中文，先给结论，再给依据（引用任务名/发现/证据哈希前缀）；数据不足时明确说“当前没有该数据”。
4. 若问题涉及越权/未授权目标，说明会被 Scope Guardrail 与审批门拦截。
"""


class ChatService:
    """Session CRUD + real LLM turn execution for the chat tab."""

    def __init__(
        self,
        store: StateStore,
        llm_runtime: LLMRuntimeManager,
        agent_config: AgentConfigService,
        overview_provider: Callable[[], dict[str, Any]],
        tasks_provider: Callable[[], list[dict[str, Any]]],
        tool_names_provider: Callable[[], list[str]],
        default_prompts: dict[str, str] | None = None,
    ) -> None:
        self.store = store
        self.llm_runtime = llm_runtime
        self.agent_config = agent_config
        self.overview_provider = overview_provider
        self.tasks_provider = tasks_provider
        self.tool_names_provider = tool_names_provider
        self.default_prompts = default_prompts or {}

    # ---------------------------------------------------------------- sessions
    def list_sessions(self) -> list[dict[str, Any]]:
        return self.store.fetchall("SELECT * FROM chat_sessions ORDER BY updated_at DESC")

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        return self.store.fetchone(
            "SELECT * FROM chat_sessions WHERE session_id = ?", (session_id,)
        )

    def list_messages(self, session_id: str) -> list[dict[str, Any]]:
        return self.store.fetchall(
            "SELECT * FROM chat_messages WHERE session_id = ? ORDER BY created_at ASC, rowid ASC",
            (session_id,),
        )

    def create_session(
        self, title: str, agent_slug: str, model_name: str, actor: str = "web_operator"
    ) -> dict[str, Any]:
        agent = self.agent_config.get(agent_slug) or self.agent_config.get("mainagent")
        if agent is None:
            raise ValueError(f"Unknown agent: {agent_slug}")
        models = {str(r.get("model_id")) for r in self.llm_runtime.list_profiles()}
        chosen_model = (model_name or "").strip()
        if chosen_model not in models:
            active = self.llm_runtime.active_profile()
            chosen_model = str(active.get("model_id")) if active else (next(iter(models), "") if models else "")
        sid = new_id("chat")
        now = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO chat_sessions (session_id, title, agent_slug, model_name, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (sid, title, agent["slug"], chosen_model, now, now),
            )
        self.store.record_audit(
            task_id="global_system",
            actor=actor,
            event_type="chat_session_created",
            payload={"session_id": sid, "agent_slug": agent["slug"], "model_name": chosen_model},
        )
        return {"session_id": sid, "title": title, "agent_slug": agent["slug"], "model_name": chosen_model}

    def update_session(self, session_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        existing = self.get_session(session_id)
        if existing is None:
            return None
        title = str(patch.get("title", existing["title"])).strip() or existing["title"]
        agent_slug = str(patch.get("agent_slug", existing["agent_slug"])).strip()
        model_name = str(patch.get("model_name", existing["model_name"])).strip()
        if "agent_slug" in patch:
            agent = self.agent_config.get(agent_slug)
            if agent is None:
                raise ValueError(f"Unknown agent: {agent_slug}")
            agent_slug = agent["slug"]
        if "model_name" in patch:
            models = {str(r.get("model_id")) for r in self.llm_runtime.list_profiles()}
            if model_name not in models:
                raise ValueError(f"Unknown LLM profile model: {model_name}")
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE chat_sessions SET title = ?, agent_slug = ?, model_name = ?, updated_at = ? WHERE session_id = ?",
                (title, agent_slug, model_name, utc_now_iso(), session_id),
            )
        return self.get_session(session_id)

    def delete_session(self, session_id: str) -> bool:
        with self.store.transaction() as conn:
            conn.execute("DELETE FROM chat_messages WHERE session_id = ?", (session_id,))
            cur = conn.execute("DELETE FROM chat_sessions WHERE session_id = ?", (session_id,))
        return cur.rowcount > 0

    # ---------------------------------------------------------------- context
    def context_bundle(self) -> dict[str, Any]:
        try:
            overview = self.overview_provider()
        except Exception:
            overview = {}
        tasks = []
        try:
            for task in self.tasks_provider()[:8]:
                tasks.append(
                    {
                        "task_id": task.get("task_id"),
                        "name": task.get("name"),
                        "status": task.get("status"),
                        "coverage_ratio": task.get("coverage_ratio"),
                        "verified_findings": task.get("verified_findings_count"),
                        "tokens_in": task.get("tokens_in"),
                        "tokens_out": task.get("tokens_out"),
                        "cost_usd": task.get("cost_usd"),
                        "stop_reason": task.get("stop_reason", ""),
                    }
                )
        except Exception:
            tasks = []
        findings = []
        for item in (overview.get("findings") or [])[:10]:
            findings.append(
                {
                    "task_name": item.get("task_name"),
                    "title": item.get("title"),
                    "severity": item.get("severity"),
                    "status": item.get("status"),
                    "evidence": (item.get("evidence") or {}).get("evidence_hashes", [])[:2]
                    if isinstance(item.get("evidence"), dict)
                    else [],
                }
            )
        runtime = self.llm_runtime.status()
        return {
            "runtime_llm": {
                key: runtime.get(key)
                for key in (
                    "source",
                    "provider_class",
                    "provider_format",
                    "model_id",
                    "api_base",
                    "thinking_mode",
                    "thinking_effort",
                    "runtime_bound",
                    "error",
                )
            },
            "tasks_summary": overview.get("tasks_summary", {}),
            "findings_summary": overview.get("findings_summary", {}),
            "assets_summary": overview.get("assets_summary", {}),
            "traffic_summary": overview.get("traffic_summary", {}),
            "token_summary": overview.get("token_summary", {}),
            "recent_tasks": tasks,
            "top_findings": findings,
            "available_tools": self.tool_names_provider(),
            "guardrails": "所有工具动作必须经 Scope 三层校验 + ToolBroker 工具契约 + DB 审批门；越界/未审批动作会被拒绝并留痕。",
        }

    def _agent_system_prompt(self, agent: dict[str, Any]) -> str:
        stored = str(agent.get("system_prompt") or "").strip()
        if stored:
            return stored
        return self.default_prompts.get(
            str(agent.get("slug")),
            "You are an XterFusion security analysis assistant. Answer strictly from provided runtime context.",
        )

    def build_system_prompt(self, agent: dict[str, Any], context: dict[str, Any]) -> str:
        return (
            self._agent_system_prompt(agent)
            + "\n\n"
            + CHAT_SYSTEM_SUFFIX
            + "\nruntime_context = "
            + json.dumps(context, ensure_ascii=False, default=str)[:12000]
        )

    # ------------------------------------------------------------------- turn
    def send_message(
        self, session_id: str, content: str, actor: str = "web_operator"
    ) -> dict[str, Any]:
        session = self.get_session(session_id)
        if session is None:
            raise ValueError(f"Chat session not found: {session_id}")
        text = (content or "").strip()
        if not text:
            raise ValueError("content is required")

        agent = self.agent_config.get(str(session["agent_slug"])) or self.agent_config.get("mainagent")
        if agent is None:
            raise ValueError("No agent configuration available for this session.")

        history = self.list_messages(session_id)[-12:]
        now = utc_now_iso()
        user_mid = new_id("msg")
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO chat_messages (message_id, session_id, role, author, content, thinking, created_at)
                VALUES (?, ?, 'user', 'operator', ?, '', ?)
                """,
                (user_mid, session_id, text, now),
            )

        provider, binding = self.llm_runtime.build_chat_provider(str(session["model_name"]))
        context = self.context_bundle()
        system_prompt = self.build_system_prompt(agent, context)
        conversation = [
            {"role": m["role"], "content": m["content"]}
            for m in history
            if m["role"] in ("user", "assistant") and str(m["content"]).strip()
        ]
        conversation.append({"role": "user", "content": text})

        error = ""
        resp = None
        try:
            resp = provider.complete_text(
                role="chat", system_prompt=system_prompt, messages=conversation, tier=ModelTier.STANDARD
            )
        except Exception as exc:  # noqa: BLE001 - surface provider errors in-chat
            error = str(exc)[:1200]

        if resp is not None and str(resp.content or "").strip():
            reply_text = resp.content
            thinking = resp.reasoning or ""
            model_name = resp.model_name or str(binding.get("model_id") or "")
            tokens_in = resp.tokens_in
            tokens_out = resp.tokens_out
            cost_usd = resp.cost_usd
            duration_ms = resp.duration_ms
        else:
            reply_text = (
                "⚠️ 本次 LLM 调用失败，未生成模型回复。\n\n"
                f"错误：{error or 'provider returned empty content'}\n\n"
                "请在「系统 → LLM」页检查激活 Profile 的模型/Base URL/API Key，并点击「测试连接」验证。"
            )
            thinking = ""
            model_name = str(binding.get("model_id") or type(provider).__name__)
            tokens_in = 0
            tokens_out = 0
            cost_usd = 0.0
            duration_ms = 0

        a_mid = new_id("msg")
        now2 = utc_now_iso()
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO chat_messages
                (message_id, session_id, role, author, content, thinking, model_name,
                 tokens_in, tokens_out, cost_usd, duration_ms, error, created_at)
                VALUES (?, ?, 'assistant', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    a_mid,
                    session_id,
                    agent["slug"],
                    reply_text,
                    thinking,
                    model_name,
                    tokens_in,
                    tokens_out,
                    float(cost_usd or 0.0),
                    int(duration_ms or 0),
                    error,
                    now2,
                ),
            )
            conn.execute(
                "UPDATE chat_sessions SET updated_at = ? WHERE session_id = ?", (now2, session_id)
            )

        self.store.record_audit(
            task_id="global_system",
            actor=actor,
            event_type="chat_llm_call",
            payload={
                "session_id": session_id,
                "agent_slug": agent["slug"],
                "requested_model": session["model_name"],
                "model_name": model_name,
                "provider_class": type(provider).__name__,
                "llm_source": binding.get("source", ""),
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "cost_usd": round(float(cost_usd or 0.0), 8),
                "duration_ms": duration_ms,
                "ok": not error,
                "error": error[:400],
            },
        )
        public_binding = {k: v for k, v in binding.items() if not str(k).startswith("_")}
        return {
            "messages": self.list_messages(session_id),
            "reply": {
                "message_id": a_mid,
                "model_name": model_name,
                "provider_class": type(provider).__name__,
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "cost_usd": round(float(cost_usd or 0.0), 8),
                "duration_ms": duration_ms,
                "ok": not error,
                "error": error,
                "thinking": thinking,
            },
            "runtime": public_binding,
        }
