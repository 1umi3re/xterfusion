"""Runtime-effective Agent configuration service (Web Console "Agent" tab).

Previously ``agent_configs`` was a pure catalogue: creating/editing an Agent row
had no observable effect on GoalAgent / PlannerAgent / NativeHarness / chat.
This service is the single read path used by the runtime and by the REST API so
that an operator-edited system prompt or tool allow-list really changes the next
LLM call / tool dispatch.
"""

from __future__ import annotations

import json
from typing import Any

from xterfusion.models import utc_now_iso
from xterfusion.storage.db import StateStore


# Which runtime consumer each builtin role actually configures.
BUILTIN_RUNTIME_ROLES: dict[str, dict[str, Any]] = {
    "goals": {
        "runtime_role": "GoalAgent 目标拆解（运行时生效）",
        "runtime_bound": True,
        "llm_agent": True,
        "default_tools": ["scope_check", "todo_dag_seed", "asset_query"],
    },
    "planner": {
        "runtime_role": "PlannerAgent 规划（运行时生效）",
        "runtime_bound": True,
        "llm_agent": True,
        "default_tools": ["distill_graph", "todo_dag_dispatch", "transfer_brief", "early_delivery_gate"],
    },
    "worker": {
        "runtime_role": "NativeHarness ReAct + 工具白名单（运行时生效）",
        "runtime_bound": True,
        "llm_agent": True,
        # ["*"] = no restriction (all ToolRegistry tools); a concrete list is enforced.
        "default_tools": ["*"],
    },
    "mainagent": {
        "runtime_role": "「对话」页分析角色（运行时生效）",
        "runtime_bound": True,
        "llm_agent": True,
        "default_tools": ["observe", "steer", "approve", "stop", "checkpoint_resume"],
    },
    "verifier": {
        "runtime_role": "IndependentVerifier 确定性复测（不调用 LLM）",
        "runtime_bound": False,
        "llm_agent": False,
        "default_tools": ["verify_finding", "verify_patch", "sha256_integrity", "isolated_reprobe"],
    },
}

# Legacy seeded prompt strings that predate runtime binding. They are replaced by
# the canonical prompt implemented in runtime/agents.py / harnesses/native.py so
# that upgrading an existing DB does not silently downgrade real-LLM behaviour.
LEGACY_BUILTIN_PROMPTS: dict[str, tuple[str, ...]] = {
    "goals": (
        "Convert authorized pentest goal into explicit non-ambiguous objectives and dependent todos.",
    ),
    "planner": (
        "Dispatch minimal strictly scoped intents for ready todos and human steering hints.",
    ),
    "worker": (
        "Execute one scoped intent step-by-step via ToolBroker, extract surface facts, and emit candidate findings.",
    ),
}

LEGACY_WORKER_TOOLS = [
    "http_probe",
    "port_check",
    "repo_inspect",
    "sandbox_cmd",
    "extract_http_surface",
]


def normalize_tools(raw: Any) -> list[str]:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            raw = [x.strip() for x in raw.split(",")]
    if not isinstance(raw, list):
        return []
    seen: list[str] = []
    for item in raw:
        value = str(item).strip()
        if value and value not in seen:
            seen.append(value)
    return seen


class AgentConfigService:
    """Read/write access to runtime-effective Agent rows."""

    def __init__(self, store: StateStore) -> None:
        self.store = store

    # ------------------------------------------------------------------ reads
    @staticmethod
    def _hydrate(row: dict[str, Any]) -> dict[str, Any]:
        data = dict(row)
        data["tools"] = normalize_tools(data.pop("tools_json", "[]"))
        data["tool_count"] = len(data["tools"])
        meta = BUILTIN_RUNTIME_ROLES.get(str(data.get("slug", "")), {})
        data["runtime_role"] = meta.get(
            "runtime_role",
            "「对话」页自定义分析角色（运行时生效）" if data.get("kind") == "custom" else "仅目录（无运行时消费者）",
        )
        data["runtime_bound"] = bool(meta.get("runtime_bound", data.get("kind") == "custom"))
        data["llm_agent"] = bool(meta.get("llm_agent", data.get("kind") == "custom"))
        data["system_prompt_customized"] = bool(str(data.get("system_prompt") or "").strip())
        return data

    def list_agents(self) -> list[dict[str, Any]]:
        rows = self.store.fetchall("SELECT * FROM agent_configs ORDER BY created_at ASC")
        return [self._hydrate(r) for r in rows]

    def get(self, slug_or_id: str) -> dict[str, Any] | None:
        row = self.store.fetchone(
            "SELECT * FROM agent_configs WHERE agent_id = ? OR slug = ?",
            (slug_or_id, slug_or_id),
        )
        return self._hydrate(row) if row else None

    def get_by_id(self, agent_id: str) -> dict[str, Any] | None:
        row = self.store.fetchone(
            "SELECT * FROM agent_configs WHERE agent_id = ?", (agent_id,)
        )
        return self._hydrate(row) if row else None

    def system_prompt(self, slug: str, default: str) -> str:
        row = self.store.fetchone(
            "SELECT system_prompt FROM agent_configs WHERE slug = ?", (slug,)
        )
        if row and str(row.get("system_prompt") or "").strip():
            return str(row["system_prompt"])
        return default

    def tools(self, slug: str) -> list[str]:
        row = self.store.fetchone(
            "SELECT tools_json FROM agent_configs WHERE slug = ?", (slug,)
        )
        if not row:
            return []
        return normalize_tools(row.get("tools_json"))

    def is_tool_allowed(self, slug: str, tool_name: str) -> tuple[bool, str]:
        allowed = self.tools(slug)
        if not allowed or "*" in allowed:
            return True, ""
        if tool_name in allowed:
            return True, ""
        return (
            False,
            f"工具 '{tool_name}' 不在 Agent「{slug}」的白名单 {allowed} 内；"
            "请在 Web 控制台「Agent」页调整绑定工具。",
        )

    # ----------------------------------------------------------------- writes
    def create_agent(
        self,
        name: str,
        slug: str,
        description: str,
        system_prompt: str,
        tools: list[str] | None = None,
    ) -> dict[str, Any]:
        from xterfusion.models import new_id

        name = str(name or "").strip()
        if not name:
            raise ValueError("name is required")
        normalized_slug = "".join(
            ch if (ch.isalnum() or ch in ("_", "-")) else "_" for ch in str(slug or "").strip().lower()
        ).strip("_")
        if not normalized_slug:
            normalized_slug = new_id("agent")
        if self.store.fetchone("SELECT agent_id FROM agent_configs WHERE slug = ?", (normalized_slug,)):
            raise ValueError(f"Agent slug already exists: {normalized_slug}")
        agent_id = new_id("agt")
        now = utc_now_iso()
        tool_list = normalize_tools(tools or [])
        with self.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO agent_configs
                (agent_id, name, slug, kind, description, system_prompt,
                 mcp_count, skill_count, tool_count, tools_json, created_at, updated_at)
                VALUES (?, ?, ?, 'custom', ?, ?, 0, 0, ?, ?, ?, ?)
                """,
                (
                    agent_id,
                    name,
                    normalized_slug,
                    str(description or "Custom penetration testing agent"),
                    str(system_prompt or "You are a specialized XterFusion security agent."),
                    len(tool_list),
                    json.dumps(tool_list, ensure_ascii=False),
                    now,
                    now,
                ),
            )
        return self.get_by_id(agent_id) or {}
    def update(self, agent_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        existing = self.get_by_id(agent_id)
        if existing is None:
            return None
        fields: dict[str, Any] = {}
        if "name" in patch and str(patch["name"]).strip():
            fields["name"] = str(patch["name"]).strip()
        if "description" in patch:
            fields["description"] = str(patch["description"])
        if "system_prompt" in patch:
            fields["system_prompt"] = str(patch["system_prompt"])
        if "tools" in patch:
            tools = normalize_tools(patch["tools"])
            fields["tools_json"] = json.dumps(tools, ensure_ascii=False)
            fields["tool_count"] = len(tools)
        if not fields:
            return existing
        fields["updated_at"] = utc_now_iso()
        assignments = ", ".join(f"{key} = ?" for key in fields)
        with self.store.transaction() as conn:
            conn.execute(
                f"UPDATE agent_configs SET {assignments} WHERE agent_id = ?",
                (*fields.values(), agent_id),
            )
        return self.get_by_id(agent_id)

    def reset(self, agent_id: str) -> dict[str, Any] | None:
        existing = self.get_by_id(agent_id)
        if existing is None:
            return None
        meta = BUILTIN_RUNTIME_ROLES.get(existing["slug"])
        if meta is None:
            return None
        tools = meta.get("default_tools", [])
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE agent_configs
                SET system_prompt = '', tools_json = ?, tool_count = ?, updated_at = ?
                WHERE agent_id = ?
                """,
                (json.dumps(tools, ensure_ascii=False), len(tools), utc_now_iso(), agent_id),
            )
        return self.get_by_id(agent_id)

    def reset_legacy_rows(self) -> int:
        """Idempotent migration: drop legacy short prompts so runtime defaults apply."""
        changed = 0
        for slug, legacy_prompts in LEGACY_BUILTIN_PROMPTS.items():
            row = self.store.fetchone(
                "SELECT agent_id, system_prompt, tools_json FROM agent_configs WHERE slug = ?",
                (slug,),
            )
            if not row:
                continue
            updates: list[str] = []
            params: list[Any] = []
            if str(row.get("system_prompt") or "").strip() in legacy_prompts:
                updates.append("system_prompt = ''")
            if slug == "worker" and normalize_tools(row.get("tools_json")) == LEGACY_WORKER_TOOLS:
                updates.append("tools_json = ?")
                params.append(json.dumps(["*"]))
            if not updates:
                continue
            params.append(utc_now_iso())
            params.append(row["agent_id"])
            with self.store.transaction() as conn:
                conn.execute(
                    f"UPDATE agent_configs SET {', '.join(updates)}, updated_at = ? WHERE agent_id = ?",
                    tuple(params),
                )
            changed += 1
        return changed
