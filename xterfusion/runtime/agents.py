"""GoalAgent, PlannerAgent (persistent cross-round Todo DAG), and WorkerAgent (§4.1, §4.4)."""

from __future__ import annotations

import json
import time
from typing import Any

from xterfusion.control.budget import BudgetManager
from xterfusion.control.controller import ControlPlane
from xterfusion.control.scope import ScopeEnforcer
from xterfusion.execution.broker import ToolBroker
from xterfusion.graphs import AssetGraph, CoverageCalculator, ExplorationGraph
from xterfusion.models import (
    ActionProposal,
    ActionStatus,
    AssetObservation,
    AssetOrigin,
    AssetType,
    EvidenceMeta,
    EvidenceStrength,
    ExplorationNode,
    ExplorationNodeType,
    ModelTier,
    NodeStatus,
    ScopePolicy,
    TodoStatus,
    new_id,
    utc_now_iso,
)
from xterfusion.runtime.context import ContextGovernor
from xterfusion.runtime.llm import DeterministicRuleProvider, LLMProvider
from xterfusion.storage.db import StateStore


GOAL_AGENT_SYSTEM_PROMPT = """You are XterFusion GoalAgent. Convert the authorized pentest goal into an explicit objective, \
success criteria, and an initial PlannerTodo DAG.
Respond ONLY with a single valid JSON object with exactly this shape:
{
  "objective": "one sentence objective",
  "success_criteria": ["criterion 1", "criterion 2"],
  "initial_todos": [
    {
      "key": "recon_http",
      "title": "short actionable step title",
      "description": "what to do and why",
      "depends_on": [],
      "required_facts": [],
      "target_hint": "authorized host from scope",
      "intent_template": {
        "action_kind": "web_recon",
        "target": "authorized host from scope",
        "port": 80,
        "paths": ["/", "/robots.txt"]
      }
    }
  ]
}
Rules:
- Produce at least one initial_todo (typically 2-4 for a full assessment).
- Use ONLY hosts/domains/ports from the provided scope (or "workspace://local" when scope.allow_local_workspace is true for CTF file analysis); never invent out-of-scope targets.
- action_kind must be one of: web_recon, exposure_validation, internal_enum, ctf_triage, ctf_web_solve, ctf_pwn_solve, ctf_reverse_solve, ctf_crypto_solve, ctf_forensics_misc_solve.
- depends_on references other todo keys. required_facts are fact tags such as http_surface_mapped or ctf_triage_completed.
- Do NOT include prose outside the JSON object."""


def _first_target(scope: dict[str, Any]) -> tuple[str, int | None]:
    hosts = list(scope.get("allowed_hosts") or [])
    domains = list(scope.get("allowed_domains") or [])
    cidrs = list(scope.get("allowed_cidrs") or [])
    target = (hosts or domains or cidrs or ["127.0.0.1"])[0]
    ports = list(scope.get("allowed_ports") or [])
    return str(target), (int(ports[0]) if ports else None)


# Fact tags actually emitted by the harnesses/verifier. GoalAgent plans must not
# invent arbitrary tags: an untagged required_fact silently blocks a todo forever.
KNOWN_FACT_TAGS = {
    "http_surface_mapped",
    "forms_discovered",
    "script_endpoints_discovered",
    "links_discovered",
    "next_stage_discovered",
    "internal_hosts_referenced",
    "repo_leak_found",
    "flag_captured",
    "env_secret_exposed",
    "backup_exposed",
    "sqli_confirmed",
    "idor_confirmed",
    "debug_exposed",
    "intranet_oa_authenticated",
    "patch_verification",
    "ctf_triage_completed",
    "ctf_binary_analyzed",
    "ctf_crypto_analyzed",
    "ctf_forensics_analyzed",
    "ctf_script_executed",
}

FACT_TAG_SYNONYMS = {
    "public_portal_flag_verified": "flag_captured",
    "public_flag_verified": "flag_captured",
    "flag_verified": "flag_captured",
    "public_flag_captured": "flag_captured",
    "dmz_intranet_disclosed": "internal_hosts_referenced",
    "intranet_disclosed": "internal_hosts_referenced",
    "internal_subnet_disclosed": "internal_hosts_referenced",
    "surface_mapped": "http_surface_mapped",
    "repo_leak": "repo_leak_found",
    "backup_leak": "backup_exposed",
}


def _normalize_fact_requirements(raw_tags: Any) -> list[str]:
    """Keep only fact tags the runtime can actually produce (with synonyms)."""
    if not isinstance(raw_tags, list):
        return []
    out: list[str] = []
    for raw in raw_tags:
        tag = str(raw or "").strip().lower()
        if not tag:
            continue
        tag = FACT_TAG_SYNONYMS.get(tag, tag)
        if tag in KNOWN_FACT_TAGS or (tag.startswith("harness_") and tag.endswith("_executed")):
            out.append(tag)
    return sorted(set(out))


def _normalize_goal_plan(
    parsed: dict[str, Any],
    raw_goal: str,
    scope: ScopePolicy,
    store: StateStore,
    task_id: str,
) -> dict[str, Any]:
    """Coerce real-LLM (often schema-drifting) goal plans into the planner contract."""
    parsed = dict(parsed or {})
    parsed.setdefault("objective", raw_goal)
    criteria = parsed.get("success_criteria")
    if isinstance(criteria, str):
        parsed["success_criteria"] = [criteria]
    elif not isinstance(criteria, list):
        parsed["success_criteria"] = []

    raw_todos = parsed.get("initial_todos")
    if not isinstance(raw_todos, list):
        raw_todos = []
        for alt in ("todos", "tasks", "steps", "plan", "attack_plan"):
            if isinstance(parsed.get(alt), list):
                raw_todos = parsed[alt]
                break
    todos = [dict(t) for t in raw_todos if isinstance(t, dict)]
    primary_target, primary_port = _first_target(scope.to_dict())

    for idx, item in enumerate(todos):
        item.setdefault("key", f"step_{idx + 1}")
        item.setdefault("title", f"Assessment step {idx + 1}")
        item.setdefault("description", "")
        if not isinstance(item.get("depends_on"), list):
            item["depends_on"] = []
        item["required_facts"] = _normalize_fact_requirements(item.get("required_facts"))
        tpl = item.get("intent_template")
        if not isinstance(tpl, dict):
            tpl = {}
            for alt in ("params", "action", "intent"):
                if isinstance(item.get(alt), dict):
                    tpl = dict(item[alt])
                    break
        tpl.setdefault("action_kind", str(item.get("action_kind") or "web_recon"))
        tpl.setdefault("target", str(item.get("target_hint") or primary_target))
        if primary_port is not None:
            tpl.setdefault("port", primary_port)
        if isinstance(item.get("paths"), list) and not tpl.get("paths"):
            tpl["paths"] = item["paths"]
        item["intent_template"] = tpl
        item.setdefault("target_hint", str(tpl.get("target") or primary_target))

    if not todos:
        # Never let a formatting slip turn a real task into a zero-step no-op.
        fallback = DeterministicRuleProvider._goal_response(
            {"raw_goal": raw_goal, "scope": scope.to_dict()}
        )
        todos = [dict(t) for t in fallback.get("initial_todos", [])]
        if not parsed["success_criteria"]:
            parsed["success_criteria"] = fallback.get("success_criteria", [])
        store.record_audit(
            task_id=task_id,
            actor="goal_agent",
            event_type="goal_agent_llm_schema_fallback",
            payload={
                "reason": "LLM returned no usable initial_todos; seeded deterministic baseline DAG.",
                "fallback_todos": [t.get("title") for t in todos],
            },
        )
    parsed["initial_todos"] = todos
    return parsed


PLANNER_AGENT_SYSTEM_PROMPT = """You are XterFusion PlannerAgent. Dispatch minimal, strictly scoped intents for the ready todos \
and human steering hints.
Respond ONLY with a single valid JSON object with exactly this shape:
{
  "intents": [
    {
      "todo_id": "todo id from ready_todos (empty string if steering-only)",
      "title": "short intent title",
      "summary": "why this intent is next",
      "action_kind": "web_recon | exposure_validation | internal_enum | steered_probe",
      "params": {"target": "in-scope host", "port": 80, "paths": ["/"]}
    }
  ]
}
Rules:
- Dispatch at most 2 intents per round.
- Prefer copying params from the ready todo's intent_template; stay strictly inside scope_policy.
- If nothing should run, return {"intents": []}.
- Do NOT include prose outside the JSON object."""


class GoalAgent:
    """Translates an ambiguous authorized goal into an explicit GoalSpec and initial Todo DAG (P1)."""

    def __init__(
        self,
        store: StateStore,
        exploration_graph: ExplorationGraph,
        control_plane: ControlPlane,
        budget_manager: BudgetManager,
        llm: LLMProvider,
        context: ContextGovernor,
        agent_config: Any | None = None,
    ) -> None:
        self.store = store
        self.exploration_graph = exploration_graph
        self.control_plane = control_plane
        self.budget_manager = budget_manager
        self.llm = llm
        self.context = context
        self.agent_config = agent_config

    def decompose(self, task_id: str, tier: ModelTier = ModelTier.STANDARD) -> ExplorationNode:
        task = self.control_plane.get_task(task_id)
        if task is None:
            raise ValueError(f"Unknown task: {task_id}")
        scope: ScopePolicy = task["scope"]
        existing_parsed = task.get("parsed_goal") if isinstance(task.get("parsed_goal"), dict) else {}
        existing_ctf_meta = existing_parsed.get("ctf_meta")

        goal_system_prompt = (
            self.agent_config.system_prompt("goals", GOAL_AGENT_SYSTEM_PROMPT)
            if self.agent_config is not None
            else GOAL_AGENT_SYSTEM_PROMPT
        )
        goal_user_payload: dict[str, Any] = {"raw_goal": task["raw_goal"], "scope": scope.to_dict()}
        if isinstance(existing_ctf_meta, dict) and existing_ctf_meta:
            goal_user_payload["ctf_meta"] = existing_ctf_meta
        resp = self.llm.complete_json(
            role="goal_agent",
            system_prompt=goal_system_prompt,
            user_payload=goal_user_payload,
            tier=tier,
        )
        self.budget_manager.record_usage(
            task_id=task_id,
            category="llm",
            actor="goal_agent",
            model_tier=resp.tier,
            tokens_in=resp.tokens_in,
            tokens_out=resp.tokens_out,
            cost_usd=resp.cost_usd,
            duration_ms=resp.duration_ms,
        )

        parsed_raw = dict(resp.parsed_json or {})
        if not parsed_raw:
            from xterfusion.harnesses.base import extract_json_payload

            parsed_raw = extract_json_payload(resp.content) or {}
        parsed = _normalize_goal_plan(parsed_raw, task["raw_goal"], scope, self.store, task_id)
        if isinstance(existing_ctf_meta, dict) and existing_ctf_meta:
            parsed["ctf_meta"] = existing_ctf_meta
        self.control_plane.set_parsed_goal(task_id, parsed)

        goal_node = self.exploration_graph.add_node(
            task_id=task_id,
            node_type=ExplorationNodeType.GOAL,
            title=task["name"],
            summary=str(parsed.get("objective", task["raw_goal"])),
            created_by="goal_agent",
            status=NodeStatus.OPEN,
            payload={
                "success_criteria": parsed.get("success_criteria", []),
                "scope": scope.to_dict(),
            },
        )

        # Seed persistent cross-round PlannerTodo DAG
        key_to_id: dict[str, str] = {}
        now = utc_now_iso()
        initial_todos = parsed.get("initial_todos", [])
        for item in initial_todos:
            key = str(item.get("key", new_id("k")))
            key_to_id[key] = new_id("todo")

        with self.store.transaction() as conn:
            for item in initial_todos:
                key = str(item.get("key", ""))
                todo_id = key_to_id.get(key, new_id("todo"))
                deps = [key_to_id.get(d, d) for d in item.get("depends_on", [])]
                conn.execute(
                    """
                    INSERT INTO planner_todos
                    (todo_id, task_id, title, description, depends_on_json, required_facts_json,
                     target_hint, intent_template_json, status, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        todo_id,
                        task_id,
                        str(item.get("title", "Unnamed step")),
                        str(item.get("description", "")),
                        json.dumps(deps),
                        json.dumps(item.get("required_facts", [])),
                        str(item.get("target_hint", "")),
                        json.dumps(item.get("intent_template", {}), ensure_ascii=False),
                        TodoStatus.PENDING.value,
                        now,
                        now,
                    ),
                )

        self.context.record_worker_trace(
            task_id=task_id,
            intent_id=goal_node.node_id,
            worker_id="goal_agent",
            step_index=0,
            summary=f"[thinking] 目标拆解完成：{len(initial_todos)} 个初始攻击链待办节点",
            content=json.dumps(
                {
                    "trace_type": "thinking",
                    "role": "goal_agent",
                    "model": resp.model_name,
                    "objective": parsed.get("objective", task["raw_goal"]),
                    "success_criteria": parsed.get("success_criteria", []),
                    "initial_todos": [
                        {"title": t.get("title"), "description": t.get("description")}
                        for t in initial_todos
                    ],
                },
                ensure_ascii=False,
            ),
        )
        self.context.mark_graph_changed(task_id)
        return goal_node


class PlannerAgent:
    """Fresh-session planner driven by distilled graph + persistent cross-round Todo DAG (§4.4)."""

    def __init__(
        self,
        store: StateStore,
        exploration_graph: ExplorationGraph,
        coverage: CoverageCalculator,
        control_plane: ControlPlane,
        budget_manager: BudgetManager,
        llm: LLMProvider,
        context: ContextGovernor,
        agent_config: Any | None = None,
    ) -> None:
        self.store = store
        self.exploration_graph = exploration_graph
        self.coverage = coverage
        self.control_plane = control_plane
        self.budget_manager = budget_manager
        self.llm = llm
        self.context = context
        self.agent_config = agent_config

    def list_todos(self, task_id: str) -> list[dict[str, Any]]:
        rows = self.store.fetchall(
            "SELECT * FROM planner_todos WHERE task_id = ? ORDER BY created_at ASC, rowid ASC",
            (task_id,),
        )
        out = []
        for r in rows:
            out.append(
                {
                    "todo_id": r["todo_id"],
                    "title": r["title"],
                    "description": r["description"],
                    "depends_on": json.loads(r["depends_on_json"]),
                    "required_facts": json.loads(r["required_facts_json"]),
                    "target_hint": r["target_hint"],
                    "intent_template": json.loads(r["intent_template_json"]),
                    "status": r["status"],
                    "dispatched_intent_id": r["dispatched_intent_id"],
                }
            )
        return out

    def mark_todo_status(self, todo_id: str, status: TodoStatus, intent_id: str = "") -> None:
        if not todo_id:
            return
        with self.store.transaction() as conn:
            conn.execute(
                """
                UPDATE planner_todos
                SET status = ?,
                    dispatched_intent_id = CASE WHEN ? != '' THEN ? ELSE dispatched_intent_id END,
                    updated_at = ?
                WHERE todo_id = ?
                """,
                (status.value, intent_id, intent_id, utc_now_iso(), todo_id),
            )

    def wakeup_and_plan(
        self,
        task_id: str,
        tier: ModelTier = ModelTier.STANDARD,
    ) -> list[ExplorationNode]:
        """Wake Planner in a fresh session; emit 0..N strictly scoped Intents."""
        task = self.control_plane.get_task(task_id)
        if task is None:
            return []
        task_scope: ScopePolicy = task["scope"]

        distilled = self.context.distill_graph_for_planner(task_id)
        present_fact_tags: set[str] = set()
        for item in distilled:
            for tag in item.get("fact_tags", []):
                present_fact_tags.add(str(tag))

        todos = self.list_todos(task_id)
        done_ids = {t["todo_id"] for t in todos if t["status"] == TodoStatus.DONE.value}
        hints = self.control_plane.list_hints(task_id, unconsumed_only=True)

        # Early delivery discipline (§2.1): if a VERIFIED flag finding already exists and no mandatory
        # internal/repo pivot or human steering hint is pending, skip remaining todos and stop cleanly.
        verified_findings = self.exploration_graph.list_nodes(
            task_id, ExplorationNodeType.FINDING, NodeStatus.VERIFIED
        )
        has_verified_flag = any(
            bool(vf.payload.get("captured_flag")) for vf in verified_findings
        )
        pending_todos = [t for t in todos if t["status"] == TodoStatus.PENDING.value]
        is_ctf_task = bool(
            task_scope.allow_local_workspace
            or (isinstance(task.get("parsed_goal"), dict) and task["parsed_goal"].get("ctf_meta"))
        )
        # In CTF mode, a verified flag satisfies the challenge objective immediately!
        if is_ctf_task and has_verified_flag and not hints:
            for pt in pending_todos:
                self.mark_todo_status(pt["todo_id"], TodoStatus.SKIPPED)
            self.store.record_audit(
                task_id=task_id,
                actor="planner_agent",
                event_type="planner_ctf_flag_verified_early_delivery",
                payload={"verified_findings": len(verified_findings)},
            )
            return []

        # Early delivery may only stop when NOTHING actionable is left. A verified
        # flag from an early (e.g. Internet/DMZ) stage must never silently skip the
        # remaining goal todos of a multi-stage campaign: that prevented the task
        # from reaching its Stage Gate and completing the full kill chain.
        if (
            has_verified_flag
            and not hints
            and not pending_todos
            and "internal_hosts_referenced" not in present_fact_tags
            and "repo_leak_found" not in present_fact_tags
        ):
            self.store.record_audit(
                task_id=task_id,
                actor="planner_agent",
                event_type="planner_early_delivery_zero_intent",
                payload={"verified_findings": len(verified_findings)},
            )
            return []

        ready_todos: list[dict[str, Any]] = []
        for t in todos:
            if t["status"] != TodoStatus.PENDING.value:
                continue
            deps_ok = all(dep in done_ids for dep in t["depends_on"])
            facts_ok = all(req in present_fact_tags for req in t["required_facts"])
            if deps_ok and facts_ok:
                ready_todos.append(t)

        # Deadlock guard: a goal plan can require a fact tag that no harness emits
        # (LLM-invented tags). If dependencies are already satisfied but only the
        # required_fact is missing, treat those facts as advisory, clear them and
        # dispatch the todo instead of stalling until the task completes early.
        if not ready_todos:
            relaxed: list[tuple[dict[str, Any], list[str]]] = []
            for t in todos:
                if t["status"] != TodoStatus.PENDING.value:
                    continue
                deps_ok = all(dep in done_ids for dep in t["depends_on"])
                unmet = [f for f in t["required_facts"] if f not in present_fact_tags]
                if deps_ok and unmet:
                    relaxed.append((t, unmet))
            if relaxed:
                with self.store.transaction() as conn:
                    for t, _unmet in relaxed:
                        conn.execute(
                            "UPDATE planner_todos SET required_facts_json = '[]', updated_at = ? WHERE todo_id = ?",
                            (utc_now_iso(), t["todo_id"]),
                        )
                self.store.record_audit(
                    task_id=task_id,
                    actor="planner_agent",
                    event_type="planner_relaxed_unmet_required_facts",
                    payload={
                        "relaxed": [
                            {"todo_id": t["todo_id"], "title": t["title"], "unmet": unmet}
                            for t, unmet in relaxed
                        ]
                    },
                )
                ready_todos = [t for t, _unmet in relaxed]

        # Dynamic cross-round Todo synthesis (§4.4): if interactive web surface was discovered
        # (forms, script endpoints, links) and no flag/finding is verified yet, enqueue deep verification.
        if (
            not ready_todos
            and not hints
            and not verified_findings
            and any(
                tag in present_fact_tags
                for tag in ("forms_discovered", "script_endpoints_discovered", "links_discovered")
            )
            and not any(t["title"].startswith("Deep verification of discovered") for t in todos)
        ):
            primary_target = (
                task_scope.allowed_hosts[0]
                if task_scope.allowed_hosts
                else (task_scope.allowed_domains[0] if task_scope.allowed_domains else "127.0.0.1")
            )
            primary_port = task_scope.allowed_ports[0] if task_scope.allowed_ports else 80
            dyn_todo_id = new_id("todo")
            now = utc_now_iso()
            dyn_tpl = {
                "action_kind": "web_recon",
                "target": primary_target,
                "port": primary_port,
                "paths": ["/"],
            }
            with self.store.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO planner_todos
                    (todo_id, task_id, title, description, depends_on_json, required_facts_json,
                     target_hint, intent_template_json, status, created_at, updated_at)
                    VALUES (?, ?, ?, ?, '[]', '[]', ?, ?, ?, ?, ?)
                    """,
                    (
                        dyn_todo_id,
                        task_id,
                        f"Deep verification of discovered forms and endpoints on {primary_target}:{primary_port}",
                        "Follow up on discovered HTML forms, script API/GraphQL endpoints, and parameters.",
                        primary_target,
                        json.dumps(dyn_tpl, ensure_ascii=False),
                        TodoStatus.PENDING.value,
                        now,
                        now,
                    ),
                )
            ready_todos.append(
                {
                    "todo_id": dyn_todo_id,
                    "title": f"Deep verification of discovered forms and endpoints on {primary_target}:{primary_port}",
                    "description": "Follow up on discovered HTML forms, script API/GraphQL endpoints, and parameters.",
                    "depends_on": [],
                    "required_facts": [],
                    "target_hint": primary_target,
                    "intent_template": dyn_tpl,
                    "status": TodoStatus.PENDING.value,
                    "dispatched_intent_id": "",
                }
            )

        # Zero-intent wakeup discipline (§4.4): if no ready todos and no new hints, do nothing!
        if not ready_todos and not hints:
            self.store.record_audit(
                task_id=task_id,
                actor="planner_agent",
                event_type="planner_zero_intent_wakeup",
                payload={"distilled_nodes": len(distilled), "pending_todos": len(todos)},
            )
            return []

        cov = self.coverage.compute_coverage(task_id, task_scope)
        briefs = self.context.get_transfer_briefs(task["name"])
        planner_system_prompt = (
            self.agent_config.system_prompt("planner", PLANNER_AGENT_SYSTEM_PROMPT)
            if self.agent_config is not None
            else PLANNER_AGENT_SYSTEM_PROMPT
        )
        resp = self.llm.complete_json(
            role="planner_agent",
            system_prompt=planner_system_prompt,
            user_payload={
                "distilled_graph": distilled,
                "ready_todos": ready_todos,
                "human_hints": hints,
                "coverage": {
                    "covered": cov["covered_scoped_assets"],
                    "total": cov["total_scoped_assets"],
                },
                "transfer_briefs": briefs,
            },
            tier=tier,
        )
        self.budget_manager.record_usage(
            task_id=task_id,
            category="llm",
            actor="planner_agent",
            model_tier=resp.tier,
            tokens_in=resp.tokens_in,
            tokens_out=resp.tokens_out,
            cost_usd=resp.cost_usd,
            duration_ms=resp.duration_ms,
        )

        if hints:
            self.control_plane.mark_hints_consumed([h["hint_id"] for h in hints])

        # Normalize real-LLM planner output into the intent contract; never let a
        # formatting drift silently produce a zero-intent round when work is ready.
        parsed_plan = dict(resp.parsed_json or {})
        if not parsed_plan:
            from xterfusion.harnesses.base import extract_json_payload

            parsed_plan = extract_json_payload(resp.content) or {}
        raw_intents = parsed_plan.get("intents")
        if not isinstance(raw_intents, list):
            raw_intents = []
            for alt in ("actions", "plan", "tasks", "dispatches"):
                if isinstance(parsed_plan.get(alt), list):
                    raw_intents = parsed_plan[alt]
                    break
        intents = [dict(x) for x in raw_intents if isinstance(x, dict)]
        todo_lookup = {t["todo_id"]: t for t in ready_todos}
        for spec in intents:
            todo_id = str(spec.get("todo_id") or "")
            if not todo_id and len(ready_todos) == 1:
                todo_id = ready_todos[0]["todo_id"]
            todo = todo_lookup.get(todo_id)
            if todo is not None:
                tpl = dict(todo.get("intent_template") or {})
                params = spec.get("params")
                if not isinstance(params, dict) or not params:
                    params = dict(tpl)
                else:
                    for param_key, param_value in tpl.items():
                        params.setdefault(param_key, param_value)
                spec["params"] = params
                # The PlannerTodo's intent_template is the authoritative execution
                # contract (Stage Gate todos carry action_kind intranet_pivot /
                # core_objective_proof which drive deterministic harness actions).
                # Never let a drifted LLM action_kind override it.
                tpl_action_kind = str(tpl.get("action_kind") or "").strip()
                if tpl_action_kind:
                    spec["action_kind"] = tpl_action_kind
                else:
                    spec.setdefault("action_kind", "web_recon")
                spec["title"] = str(spec.get("title") or todo.get("title") or "Scoped Intent")
                spec["summary"] = str(spec.get("summary") or todo.get("description") or "")
            else:
                if not isinstance(spec.get("params"), dict):
                    spec["params"] = {}
                spec.setdefault("action_kind", "web_recon")
                spec.setdefault("title", "Scoped Intent")
                spec.setdefault("summary", "")
            spec["todo_id"] = todo_id
        if not intents and ready_todos:
            fallback = DeterministicRuleProvider._planner_response(
                {"ready_todos": ready_todos, "human_hints": hints}
            )
            intents = [dict(x) for x in fallback.get("intents", []) if isinstance(x, dict)]
            self.store.record_audit(
                task_id=task_id,
                actor="planner_agent",
                event_type="planner_agent_llm_schema_fallback",
                payload={
                    "reason": "LLM returned no usable intents while ready todos exist; dispatched deterministic baseline.",
                    "ready_todos": [t.get("title") for t in ready_todos],
                },
            )

        goal_nodes = self.exploration_graph.list_nodes(task_id, ExplorationNodeType.GOAL)
        goal_ids = [goal_nodes[0].node_id] if goal_nodes else []

        created_intents: list[ExplorationNode] = []
        for spec in intents:
            # Every intent carries explicit inherited ScopePolicy (strict subset of task_scope)
            intent_scope = ScopePolicy.from_dict(task_scope.to_dict())
            ok_inh, inh_reason = ScopeEnforcer.validate_inheritance(task_scope, intent_scope)
            if not ok_inh:
                raise RuntimeError(f"Planner produced invalid scope: {inh_reason}")

            todo_id = str(spec.get("todo_id", ""))
            intent_node = self.exploration_graph.add_node(
                task_id=task_id,
                node_type=ExplorationNodeType.INTENT,
                title=str(spec.get("title", "Scoped Intent")),
                summary=str(spec.get("summary", "")),
                created_by="planner_agent",
                status=NodeStatus.OPEN,
                payload={
                    "todo_id": todo_id,
                    "action_kind": spec.get("action_kind", "web_recon"),
                    "params": spec.get("params", {}),
                    "scope_policy": intent_scope.to_dict(),
                    "unknown_asset_rule": "STOP_AND_REPORT",
                },
                parent_node_ids=goal_ids,
                edge_type="planned_from",
            )
            if todo_id:
                self.mark_todo_status(todo_id, TodoStatus.DISPATCHED, intent_node.node_id)
            created_intents.append(intent_node)

        self.context.record_worker_trace(
            task_id=task_id,
            intent_id=created_intents[0].node_id if created_intents else "planner_wakeup",
            worker_id="planner_agent",
            step_index=len(created_intents),
            summary=f"[thinking] 规划者态势研判：基于 {len(distilled)} 个蒸馏图节点派发 {len(created_intents)} 条受控意图",
            content=json.dumps(
                {
                    "trace_type": "thinking",
                    "role": "planner_agent",
                    "model": resp.model_name,
                    "distilled_nodes_count": len(distilled),
                    "present_fact_tags": sorted(present_fact_tags),
                    "coverage": {
                        "covered": cov["covered_scoped_assets"],
                        "total": cov["total_scoped_assets"],
                    },
                    "dispatched_intents": [
                        {
                            "intent_id": n.node_id,
                            "title": n.title,
                            "summary": n.summary,
                            "action_kind": n.payload.get("action_kind"),
                            "params": n.payload.get("params"),
                        }
                        for n in created_intents
                    ],
                },
                ensure_ascii=False,
            ),
        )
        return created_intents


class WorkerAgent:
    """Claims a single Intent, delegates execution to the selected AgentHarness (native/pi/dsh/claude), and stops (§2.2, §4.4)."""

    def __init__(
        self,
        store: StateStore,
        asset_graph: AssetGraph,
        exploration_graph: ExplorationGraph,
        broker: ToolBroker,
        budget_manager: BudgetManager,
        context: ContextGovernor,
        planner: PlannerAgent,
        harness: Any | None = None,
    ) -> None:
        self.store = store
        self.asset_graph = asset_graph
        self.exploration_graph = exploration_graph
        self.broker = broker
        self.budget_manager = budget_manager
        self.context = context
        self.planner = planner
        if harness is None:
            from xterfusion.harnesses.native import NativeHarness
            from xterfusion.runtime.llm import DeterministicRuleProvider

            self.harness = NativeHarness(
                store=store,
                asset_graph=asset_graph,
                exploration_graph=exploration_graph,
                broker=broker,
                budget_manager=budget_manager,
                context=context,
                llm=DeterministicRuleProvider(),
            )
        else:
            self.harness = harness

    def execute_intent(
        self,
        intent_node: ExplorationNode,
        worker_id: str | None = None,
        harness: Any | None = None,
    ) -> dict[str, Any]:
        """Claim 1 intent -> run via pluggable AgentHarness -> write back facts/findings -> stop."""
        from xterfusion.harnesses.base import HarnessContext

        wid = worker_id or new_id("worker")
        task_id = intent_node.task_id
        active_harness = harness or self.harness
        t0 = time.monotonic()

        self.exploration_graph.update_status(intent_node.node_id, NodeStatus.IN_PROGRESS, actor=wid)
        intent_scope = ScopePolicy.from_dict(intent_node.payload.get("scope_policy", {}))
        action_kind = str(intent_node.payload.get("action_kind", "web_recon"))
        params = dict(intent_node.payload.get("params", {}))
        todo_id = str(intent_node.payload.get("todo_id", ""))

        peer_traces = self.context.search_peer_traces(task_id, exclude_worker_id=wid, limit=5)
        distilled = self.context.distill_graph_for_planner(task_id)
        briefs = self.context.get_transfer_briefs(intent_node.title)

        ctx = HarnessContext(
            task_id=task_id,
            intent_id=intent_node.node_id,
            worker_id=wid,
            title=intent_node.title,
            summary=intent_node.summary,
            action_kind=action_kind,
            params=params,
            scope_policy=intent_scope,
            distilled_facts=distilled,
            peer_traces=peer_traces,
            transfer_briefs=briefs,
        )
        h_res = active_harness.execute_intent(ctx)

        # Early-fact watchdog (§4.4): flag anomaly if worker produced 0 new facts
        if not h_res.fact_ids:
            self.store.record_audit(
                task_id=task_id,
                actor=wid,
                event_type="early_fact_anomaly",
                payload={
                    "intent_id": intent_node.node_id,
                    "harness": h_res.harness_name,
                    "error": h_res.error,
                    "message": "Worker completed intent without writing any new Fact.",
                },
            )

        final_status = NodeStatus.FAILED if h_res.error and not h_res.fact_ids else NodeStatus.COMPLETED
        self.exploration_graph.update_status(
            intent_node.node_id,
            final_status,
            actor=wid,
            extra_payload={
                "handoff_summary": h_res.handoff_summary,
                "worker_id": wid,
                "harness_name": h_res.harness_name,
                "raw_transcript_hash": h_res.raw_transcript_hash,
                "harness_error": h_res.error,
            },
        )
        if todo_id:
            self.planner.mark_todo_status(
                todo_id,
                TodoStatus.DONE if final_status == NodeStatus.COMPLETED else TodoStatus.FAILED,
                intent_node.node_id,
            )

        self.context.mark_graph_changed(task_id)
        elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
        return {
            "intent_id": intent_node.node_id,
            "worker_id": wid,
            "harness_name": h_res.harness_name,
            "fact_ids": h_res.fact_ids,
            "finding_ids": h_res.finding_ids,
            "handoff_summary": h_res.handoff_summary,
            "tool_errors": h_res.tool_errors,
            "error": h_res.error,
            "duration_ms": elapsed_ms,
        }


def _safe_json(text: str) -> dict[str, Any]:
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _looks_like_ip(val: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(val)
        return True
    except ValueError:
        return False
