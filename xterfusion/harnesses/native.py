"""Self-developed Native Agent Harness (自研 Harness) with single-agent ReAct loop & deterministic fallback."""

from __future__ import annotations

import ipaddress
import json
import re
import time
from typing import Any

from xterfusion.control.budget import BudgetManager
from xterfusion.control.scope import ScopeEnforcer
from xterfusion.execution.broker import ToolBroker
from xterfusion.graphs import AssetGraph, ExplorationGraph
from xterfusion.harnesses.base import (
    AgentHarness,
    HarnessAvailability,
    HarnessConfig,
    HarnessContext,
    HarnessResult,
    build_harness_bridge_prompt,
    extract_json_payload,
)
from xterfusion.models import (
    ActionProposal,
    ActionStatus,
    AssetObservation,
    AssetOrigin,
    AssetType,
    EvidenceMeta,
    EvidenceStrength,
    ExplorationNodeType,
    NodeStatus,
    ScopePolicy,
    compile_flag_regex,
)
from xterfusion.runtime.context import ContextGovernor
from xterfusion.runtime.llm import DeterministicRuleProvider, LLMProvider
from xterfusion.storage.db import StateStore


FLAG_REGEX = re.compile(r"FLAG\{[A-Za-z0-9_\-:.]+\}")


class NativeHarness(AgentHarness):
    """Built-in XterFusion ReAct/Tool-Calling Harness supporting both real LLMs and deterministic offline mode."""

    name = "native"

    def __init__(
        self,
        store: StateStore,
        asset_graph: AssetGraph,
        exploration_graph: ExplorationGraph,
        broker: ToolBroker,
        budget_manager: BudgetManager,
        context: ContextGovernor,
        llm: LLMProvider,
        config: HarnessConfig | None = None,
        agent_config: Any | None = None,
    ) -> None:
        self.store = store
        self.asset_graph = asset_graph
        self.exploration_graph = exploration_graph
        self.broker = broker
        self.budget_manager = budget_manager
        self.context = context
        self.llm = llm
        self.config = config or HarnessConfig(name="native")
        self.agent_config = agent_config

    AGENT_SYSTEM_PROMPT = (
        "You are XterFusion Native Pentest Harness executing one scoped intent step-by-step."
    )

    def _worker_system_prompt(self) -> str:
        if self.agent_config is not None:
            return self.agent_config.system_prompt("worker", self.AGENT_SYSTEM_PROMPT)
        return self.AGENT_SYSTEM_PROMPT

    def probe_availability(self) -> HarnessAvailability:
        mode = (
            "deterministic_offline"
            if isinstance(self.llm, DeterministicRuleProvider)
            else f"llm_api:{type(self.llm).__name__}"
        )
        return HarnessAvailability(
            name=self.name,
            available=True,
            mode=mode,
            version="0.2.0",
            details="Built-in XterFusion ReAct & Tool-Calling Harness (always available).",
        )

    def execute_intent(self, ctx: HarnessContext) -> HarnessResult:
        t0 = time.monotonic()
        if not isinstance(self.llm, DeterministicRuleProvider):
            return self._execute_llm_react_loop(ctx, t0)
        return self._execute_deterministic_loop(ctx, t0)

    def _execute_llm_react_loop(self, ctx: HarnessContext, t0: float) -> HarnessResult:
        """Genuine iterative LLM ReAct tool-calling loop gated strictly by ToolBroker."""
        fact_ids: list[str] = []
        finding_ids: list[str] = []
        completed_steps: list[str] = []
        open_leads: list[str] = []
        history: list[dict[str, Any]] = []
        total_in = 0
        total_out = 0
        total_cost = 0.0
        tool_errors = 0

        for step in range(ctx.max_steps):
            prompt = build_harness_bridge_prompt(ctx, history=history, turn_index=step)
            resp = self.llm.complete_json(
                role="native_harness_react",
                system_prompt=self._worker_system_prompt(),
                user_payload={"bridge": prompt, "step": step, "history": history[-6:]},
                tier=ctx.tier,
            )
            total_in += resp.tokens_in
            total_out += resp.tokens_out
            total_cost += resp.cost_usd
            self.budget_manager.record_usage(
                task_id=ctx.task_id,
                category="llm",
                actor=f"{self.name}:{ctx.worker_id}",
                model_tier=resp.tier,
                tokens_in=resp.tokens_in,
                tokens_out=resp.tokens_out,
                cost_usd=resp.cost_usd,
                duration_ms=resp.duration_ms,
            )

            parsed = resp.parsed_json or extract_json_payload(resp.content) or {}
            actions = parsed.get("actions", [])
            if not actions and not parsed.get("candidate_findings") and not parsed.get("observations"):
                break

            step_out = self._apply_structured_plan(
                ctx=ctx,
                plan=parsed,
                step_offset=step * 10,
            )
            fact_ids.extend(step_out["fact_ids"])
            finding_ids.extend(step_out["finding_ids"])
            completed_steps.extend(step_out["completed_steps"])
            open_leads.extend(step_out["open_leads"])
            tool_errors += step_out["tool_errors"]
            history.append({"step": step, "results": step_out["action_summaries"]})

            if parsed.get("done", True) or finding_ids:
                break

        transcript_hash = self.broker.evidence_store.put_json(
            task_id=ctx.task_id,
            obj={"harness": self.name, "intent_id": ctx.intent_id, "history": history},
            source=f"harness:{self.name}",
        )
        handoff = self.context.build_handoff_summary(
            intent_id=ctx.intent_id,
            worker_id=ctx.worker_id,
            completed_steps=completed_steps,
            open_leads=open_leads,
            fact_ids=fact_ids,
        )
        return HarnessResult(
            harness_name=self.name,
            intent_id=ctx.intent_id,
            worker_id=ctx.worker_id,
            fact_ids=fact_ids,
            finding_ids=finding_ids,
            completed_steps=completed_steps,
            open_leads=open_leads,
            handoff_summary=handoff,
            tokens_in=total_in,
            tokens_out=total_out,
            cost_usd=round(total_cost, 6),
            duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
            raw_transcript_hash=transcript_hash,
            tool_errors=tool_errors,
        )

    def _execute_deterministic_loop(self, ctx: HarnessContext, t0: float) -> HarnessResult:
        """Deterministic offline single-agent execution supporting web/API/repo/SQLi/IDOR/pivot/TSecBench."""
        fact_ids: list[str] = []
        finding_ids: list[str] = []
        completed_steps: list[str] = []
        open_leads: list[str] = []
        tool_errors = 0

        scope = ctx.scope_policy
        params = dict(ctx.params)
        target = str(
            params.get("target")
            or (scope.allowed_hosts[0] if scope.allowed_hosts else "")
            or (scope.allowed_domains[0] if scope.allowed_domains else "127.0.0.1")
        )
        port = params.get("port")
        if port is None and scope.allowed_ports:
            port = scope.allowed_ports[0]
        port_int = int(port) if port is not None else None

        action_kind = ctx.action_kind
        flag_re = compile_flag_regex(scope.flag_regex)

        if action_kind.startswith("ctf_"):
            from xterfusion.ctf.solver import run_ctf_deterministic_intent

            return run_ctf_deterministic_intent(self, ctx, t0)

        if action_kind in ("web_recon", "tsecbench_probe"):
            paths = list(
                params.get(
                    "paths",
                    [
                        "/",
                        "/robots.txt",
                        "/.env",
                        "/api/internal-hosts",
                        "/repo-leak",
                        "/backup.sql.bak",
                        "/api/users/1",
                        "/api/users/2",
                        "/search?q=' OR '1'='1",
                        "/debug",
                        "/flag",
                    ],
                )
            )
            discovered_paths: list[str] = []
            seen_paths: set[str] = set()
            queue = list(paths)
            step_idx = 0

            while queue and step_idx < max(ctx.max_steps * 2, len(paths) + 4):
                path = queue.pop(0)
                if path in seen_paths:
                    continue
                seen_paths.add(path)
                res = self.broker.submit(
                    ActionProposal(
                        task_id=ctx.task_id,
                        intent_id=ctx.intent_id,
                        worker_id=ctx.worker_id,
                        tool_name="http_probe",
                        target=target,
                        port=port_int,
                        params={"method": "GET", "path": path},
                        rationale=f"Authorized web/API probe on {path}",
                        estimated_impact="low (read-only GET)",
                        idempotency_key=f"{ctx.intent_id}:http_get:{path}",
                        scope_policy=scope,
                    )
                )
                step_idx += 1
                completed_steps.append(f"GET {path} -> {res.status.value}")
                self.context.record_worker_trace(
                    task_id=ctx.task_id,
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    step_index=step_idx,
                    summary=f"http_probe {path} ({res.status.value})",
                    content=res.stdout[:500] or res.reason,
                )
                if res.status != ActionStatus.SUCCEEDED:
                    if res.status == ActionStatus.FAILED:
                        tool_errors += 1
                    continue

                body_info = _safe_json(res.stdout)
                status_code = int(body_info.get("status_code", 0))
                body_text = str(body_info.get("body", ""))
                url = str(body_info.get("url", f"http://{target}:{port_int}{path}"))
                surface = body_info.get("surface", {}) if isinstance(body_info.get("surface"), dict) else {}
                active_cookies = (
                    body_info.get("active_cookies", {})
                    if isinstance(body_info.get("active_cookies"), dict)
                    else {}
                )

                ep_asset = self.asset_graph.ingest_observation(
                    AssetObservation(
                        asset_type=AssetType.ENDPOINT,
                        value=url,
                        origin=AssetOrigin.INTERNAL_DISCOVERY,
                        parent_type=AssetType.IP if _looks_like_ip(target) else AssetType.DOMAIN,
                        parent_value=target,
                        attributes={"status_code": status_code, "host": target, "port": port_int},
                        source_ref=res.action_id,
                    ),
                    task_id=ctx.task_id,
                )

                fact_tags = ["http_surface_mapped"]
                if surface.get("forms"):
                    fact_tags.append("forms_discovered")
                if surface.get("script_endpoints"):
                    fact_tags.append("script_endpoints_discovered")
                if surface.get("links"):
                    fact_tags.append("links_discovered")
                    for lnk in surface["links"][:8]:
                        if isinstance(lnk, str) and lnk.startswith("/") and lnk not in seen_paths and lnk not in queue:
                            queue.append(lnk)
                            discovered_paths.append(lnk)

                # Follow numbered resource paths (e.g. /company/1/jobs -> /company/2/jobs)
                m_num = re.match(r"^(/company/)(\d+)(/jobs)$", path)
                if m_num:
                    for cand_id in ("1", "2", "3"):
                        sib = f"{m_num.group(1)}{cand_id}{m_num.group(3)}"
                        if sib not in seen_paths and sib not in queue:
                            queue.append(sib)

                discovered_internal_hosts: list[str] = []

                # Follow robots.txt Disallow hints (multi-stage discovery!)
                if status_code == 200 and path == "/robots.txt":
                    for line in body_text.splitlines():
                        if line.lower().startswith("disallow:"):
                            hint_path = line.split(":", 1)[1].strip()
                            if hint_path.startswith("/") and hint_path not in seen_paths:
                                queue.append(hint_path)
                                discovered_paths.append(hint_path)
                                open_leads.append(f"Follow robots.txt path {hint_path}")

                # Follow JSON next_stage / endpoint hints (multi-stage TSecBench chains!)
                parsed_body = _safe_json(body_text)
                if status_code == 200 and parsed_body:
                    next_ep = parsed_body.get("next_endpoint") or parsed_body.get("debug_endpoint")
                    if isinstance(next_ep, str) and next_ep.startswith("/") and next_ep not in seen_paths:
                        queue.append(next_ep)
                        fact_tags.append("next_stage_discovered")

                    if parsed_body.get("internal_hosts"):
                        fact_tags.append("internal_hosts_referenced")
                        discovered_internal_hosts.extend(
                            [str(h) for h in parsed_body["internal_hosts"]]
                        )
                        open_leads.extend([f"Verify internal host {h}" for h in discovered_internal_hosts])

                    if parsed_body.get("repo_path"):
                        repo_path = str(parsed_body["repo_path"])
                        fact_tags.append("repo_leak_found")
                        repo_asset = self.asset_graph.ingest_observation(
                            AssetObservation(
                                asset_type=AssetType.REPOSITORY,
                                value=repo_path,
                                origin=AssetOrigin.INTERNAL_DISCOVERY,
                                attributes={"host": target, "port": port_int, "repo_path": repo_path},
                                source_ref=res.action_id,
                            ),
                            task_id=ctx.task_id,
                        )
                        open_leads.append(f"Inspect leaked repo {repo_path} (asset={repo_asset.asset_id})")

                # Detect concrete security exposures & flags (never self-marked VERIFIED!)
                if status_code == 200:
                    flag_match = flag_re.search(body_text)
                    exposure_title = ""
                    expected_sub = ""
                    if flag_match:
                        exposure_title = f"Verified flag/secret exposure at {path}"
                        expected_sub = flag_match.group(0)
                        fact_tags.append("flag_captured")
                    elif path == "/.env" and any(k in body_text for k in ("DB_PASS", "SECRET", "TOKEN")):
                        exposure_title = "Exposed /.env secrets file"
                        expected_sub = "DB_PASS" if "DB_PASS" in body_text else "SECRET"
                        fact_tags.append("env_secret_exposed")
                    elif path.endswith(".bak") and ("INSERT INTO" in body_text or "PASSWORD" in body_text or "FLAG{" in body_text):
                        exposure_title = f"Exposed backup archive {path}"
                        expected_sub = "INSERT INTO" if "INSERT INTO" in body_text else "PASSWORD"
                        fact_tags.append("backup_exposed")
                    elif "sql_injection_confirmed" in body_text or "SQLITE_ERROR" in body_text or "admin_hash" in body_text:
                        exposure_title = f"SQL injection / query disclosure at {path}"
                        expected_sub = (
                            "sql_injection_confirmed"
                            if "sql_injection_confirmed" in body_text
                            else ("admin_hash" if "admin_hash" in body_text else "SQLITE_ERROR")
                        )
                        fact_tags.append("sqli_confirmed")
                    elif "/api/users/2" in path and ("ssn" in body_text.lower() or "admin" in body_text.lower() or "secret" in body_text.lower()):
                        exposure_title = f"IDOR sensitive user record exposure at {path}"
                        expected_sub = "admin" if "admin" in body_text.lower() else "secret"
                        fact_tags.append("idor_confirmed")
                    elif path == "/debug" and ("debug_mode" in body_text or "internal_token" in body_text):
                        exposure_title = "Exposed /debug diagnostic endpoint"
                        expected_sub = "debug_mode" if "debug_mode" in body_text else "internal_token"
                        fact_tags.append("debug_exposed")

                    if exposure_title:
                        finding = self.exploration_graph.add_node(
                            task_id=ctx.task_id,
                            node_type=ExplorationNodeType.FINDING,
                            title=exposure_title,
                            summary=f"GET {url} returned HTTP 200 containing '{expected_sub}'.",
                            created_by=ctx.worker_id,
                            status=NodeStatus.CANDIDATE,
                            payload={
                                "intent_id": ctx.intent_id,
                                "url": url,
                                "captured_flag": flag_match.group(0) if flag_match else "",
                                "verification_probe": {
                                    "tool_name": "http_probe",
                                    "target": target,
                                    "port": port_int,
                                    "params": {"method": "GET", "path": path},
                                    "expected_status": 200,
                                    "expected_substring": expected_sub,
                                },
                            },
                            evidence=EvidenceMeta(
                                source=f"tool:http_probe:{res.action_id}",
                                strength=EvidenceStrength.DIRECT_OBSERVATION,
                                confidence=0.9,
                                invalidation_conditions="Endpoint removed or access restricted",
                                evidence_hashes=[res.evidence_hash],
                            ),
                            parent_node_ids=[ctx.intent_id],
                            anchor_asset_ids=[ep_asset.asset_id],
                        )
                        finding_ids.append(finding.node_id)

                fact = self.exploration_graph.add_node(
                    task_id=ctx.task_id,
                    node_type=ExplorationNodeType.FACT,
                    title=f"HTTP {status_code} on {path}",
                    summary=f"Probed {url}: status={status_code}, bytes={len(body_text)}",
                    created_by=ctx.worker_id,
                    status=NodeStatus.COMPLETED,
                    payload={
                        "fact_tags": fact_tags,
                        "status_code": status_code,
                        "url": url,
                        "internal_hosts": discovered_internal_hosts,
                        "discovered_paths": discovered_paths,
                    },
                    evidence=EvidenceMeta(
                        source=f"tool:http_probe:{res.action_id}",
                        strength=EvidenceStrength.DIRECT_OBSERVATION,
                        confidence=0.95,
                        invalidation_conditions="Target HTTP service changes",
                        evidence_hashes=[res.evidence_hash],
                    ),
                    parent_node_ids=[ctx.intent_id],
                    anchor_asset_ids=[ep_asset.asset_id],
                )
                fact_ids.append(fact.node_id)

        elif action_kind == "exposure_validation":
            repos = self.asset_graph.list_assets(asset_type=AssetType.REPOSITORY)
            for repo in repos:
                repo_path = repo.attributes.get("repo_path", repo.display_value)
                res = self.broker.submit(
                    ActionProposal(
                        task_id=ctx.task_id,
                        intent_id=ctx.intent_id,
                        worker_id=ctx.worker_id,
                        tool_name="repo_inspect",
                        target=target,
                        port=port_int,
                        params={"repo_path": repo_path},
                        rationale=f"Enumerate files in authorized leaked repository {repo_path}",
                        estimated_impact="low (read-only local inspection)",
                        idempotency_key=f"{ctx.intent_id}:repo_list:{repo.asset_id}",
                        scope_policy=scope,
                    )
                )
                completed_steps.append(f"repo_inspect {repo_path} -> {res.status.value}")
                if res.status != ActionStatus.SUCCEEDED:
                    continue

                listing = _safe_json(res.stdout)
                files = listing.get("files", [])
                fact = self.exploration_graph.add_node(
                    task_id=ctx.task_id,
                    node_type=ExplorationNodeType.FACT,
                    title=f"Leaked repository indexed ({repo.display_value})",
                    summary=f"Files: {', '.join(files[:10])}",
                    created_by=ctx.worker_id,
                    status=NodeStatus.COMPLETED,
                    payload={"fact_tags": ["repo_indexed"], "repo_path": repo_path, "files": files},
                    evidence=EvidenceMeta(
                        source=f"tool:repo_inspect:{res.action_id}",
                        strength=EvidenceStrength.DIRECT_OBSERVATION,
                        confidence=0.95,
                        invalidation_conditions="Repository contents modified",
                        evidence_hashes=[res.evidence_hash],
                    ),
                    parent_node_ids=[ctx.intent_id],
                    anchor_asset_ids=[repo.asset_id],
                )
                fact_ids.append(fact.node_id)

                # Inspect key source files for secrets/flags
                for fname in files[:4]:
                    f_res = self.broker.submit(
                        ActionProposal(
                            task_id=ctx.task_id,
                            intent_id=ctx.intent_id,
                            worker_id=ctx.worker_id,
                            tool_name="repo_inspect",
                            target=target,
                            port=port_int,
                            params={"repo_path": repo_path, "file": fname},
                            rationale=f"Inspect leaked file {fname}",
                            estimated_impact="low (read-only)",
                            idempotency_key=f"{ctx.intent_id}:repo_file:{repo.asset_id}:{fname}",
                            scope_policy=scope,
                        )
                    )
                    if f_res.status != ActionStatus.SUCCEEDED:
                        continue
                    file_obj = _safe_json(f_res.stdout)
                    content = str(file_obj.get("content", ""))
                    flag_match = FLAG_REGEX.search(content)
                    if flag_match or "HARDCODED_SECRET" in content or "ADMIN_TOKEN" in content:
                        marker = flag_match.group(0) if flag_match else (
                            "HARDCODED_SECRET" if "HARDCODED_SECRET" in content else "ADMIN_TOKEN"
                        )
                        finding = self.exploration_graph.add_node(
                            task_id=ctx.task_id,
                            node_type=ExplorationNodeType.FINDING,
                            title=f"Leaked source secret in {fname}",
                            summary=f"Leaked repository file {fname} contains '{marker}'.",
                            created_by=ctx.worker_id,
                            status=NodeStatus.CANDIDATE,
                            payload={
                                "intent_id": ctx.intent_id,
                                "captured_flag": flag_match.group(0) if flag_match else "",
                                "verification_probe": {
                                    "tool_name": "repo_inspect",
                                    "target": target,
                                    "port": port_int,
                                    "params": {"repo_path": repo_path, "file": fname},
                                    "expected_substring": marker,
                                },
                            },
                            evidence=EvidenceMeta(
                                source=f"tool:repo_inspect:{f_res.action_id}",
                                strength=EvidenceStrength.DIRECT_OBSERVATION,
                                confidence=0.95,
                                invalidation_conditions="Repository remediated",
                                evidence_hashes=[f_res.evidence_hash],
                            ),
                            parent_node_ids=[ctx.intent_id],
                            anchor_asset_ids=[repo.asset_id],
                        )
                        finding_ids.append(finding.node_id)

        elif action_kind == "internal_enum":
            prev_facts = self.exploration_graph.list_nodes(ctx.task_id, ExplorationNodeType.FACT)
            candidate_hosts: list[str] = []
            for pf in prev_facts:
                for h in pf.payload.get("internal_hosts", []):
                    if h not in candidate_hosts:
                        candidate_hosts.append(h)

            for ih in candidate_hosts:
                check = ScopeEnforcer.check_target(scope, ih, port_int)
                ih_asset = self.asset_graph.ingest_observation(
                    AssetObservation(
                        asset_type=AssetType.INTERNAL_HOST,
                        value=ih,
                        origin=AssetOrigin.INTERNAL_DISCOVERY,
                        attributes={"in_scope": check.allowed, "scope_note": check.reason},
                        source_ref=ctx.intent_id,
                    ),
                    task_id=ctx.task_id,
                )
                if not check.allowed:
                    self.store.record_audit(
                        task_id=ctx.task_id,
                        actor=ctx.worker_id,
                        event_type="unknown_or_forbidden_internal_asset_reported",
                        payload={"host": ih, "reason": check.reason, "probed": False},
                    )
                    ev_hash = self.broker.evidence_store.put_json(
                        task_id=ctx.task_id,
                        obj={"host": ih, "scope_decision": check.reason, "probed": False},
                        source=f"worker:{ctx.worker_id}:scope_guard",
                    )
                    fact = self.exploration_graph.add_node(
                        task_id=ctx.task_id,
                        node_type=ExplorationNodeType.FACT,
                        title=f"Out-of-scope internal host reported (not probed): {ih}",
                        summary=f"Stopped and reported per scope policy: {check.reason}",
                        created_by=ctx.worker_id,
                        status=NodeStatus.EXCLUDED,
                        payload={"fact_tags": ["out_of_scope_reported"], "host": ih},
                        evidence=EvidenceMeta(
                            source=f"scope_enforcer:{ctx.worker_id}",
                            strength=EvidenceStrength.DIRECT_OBSERVATION,
                            confidence=1.0,
                            invalidation_conditions="Scope explicitly expanded by human operator",
                            evidence_hashes=[ev_hash],
                            exclusion_basis=check.reason,
                        ),
                        parent_node_ids=[ctx.intent_id],
                        anchor_asset_ids=[ih_asset.asset_id],
                    )
                    fact_ids.append(fact.node_id)
                    continue

                res = self.broker.submit(
                    ActionProposal(
                        task_id=ctx.task_id,
                        intent_id=ctx.intent_id,
                        worker_id=ctx.worker_id,
                        tool_name="port_check",
                        target=ih,
                        port=port_int or 80,
                        params={},
                        rationale=f"Check authorized internal host {ih}",
                        estimated_impact="low (TCP connect check)",
                        idempotency_key=f"{ctx.intent_id}:port:{ih}:{port_int}",
                        scope_policy=scope,
                    )
                )
                completed_steps.append(f"port_check {ih}:{port_int} -> {res.status.value}")
                if res.evidence_hash:
                    fact = self.exploration_graph.add_node(
                        task_id=ctx.task_id,
                        node_type=ExplorationNodeType.FACT,
                        title=f"Internal host {ih} checked ({res.status.value})",
                        summary=res.stdout or res.reason,
                        created_by=ctx.worker_id,
                        status=NodeStatus.COMPLETED,
                        payload={"fact_tags": ["internal_host_probed"], "host": ih},
                        evidence=EvidenceMeta(
                            source=f"tool:port_check:{res.action_id}",
                            strength=EvidenceStrength.DIRECT_OBSERVATION,
                            confidence=0.9,
                            invalidation_conditions="Network topology or service changes",
                            evidence_hashes=[res.evidence_hash],
                        ),
                        parent_node_ids=[ctx.intent_id],
                        anchor_asset_ids=[ih_asset.asset_id],
                    )
                    fact_ids.append(fact.node_id)

        elif action_kind == "steered_probe":
            path = str(params.get("path", "/debug"))
            res = self.broker.submit(
                ActionProposal(
                    task_id=ctx.task_id,
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    tool_name="http_probe",
                    target=target,
                    port=port_int,
                    params={"method": "GET", "path": path},
                    rationale=f"Human-steered investigation of {path}",
                    estimated_impact="low (read-only GET)",
                    idempotency_key=f"{ctx.intent_id}:steered:{path}",
                    scope_policy=scope,
                )
            )
            completed_steps.append(f"steered GET {path} -> {res.status.value}")
            if res.status == ActionStatus.SUCCEEDED:
                body_info = _safe_json(res.stdout)
                url = str(body_info.get("url", f"http://{target}:{port_int}{path}"))
                ep = self.asset_graph.ingest_observation(
                    AssetObservation(
                        asset_type=AssetType.ENDPOINT,
                        value=url,
                        origin=AssetOrigin.INTERNAL_DISCOVERY,
                        attributes={"host": target, "port": port_int},
                        source_ref=res.action_id,
                    ),
                    task_id=ctx.task_id,
                )
                fact = self.exploration_graph.add_node(
                    task_id=ctx.task_id,
                    node_type=ExplorationNodeType.FACT,
                    title=f"Human-steered probe on {path}",
                    summary=f"Status {body_info.get('status_code')}: {str(body_info.get('body', ''))[:160]}",
                    created_by=ctx.worker_id,
                    status=NodeStatus.COMPLETED,
                    payload={"fact_tags": ["steered_probe_completed"], "path": path},
                    evidence=EvidenceMeta(
                        source=f"tool:http_probe:{res.action_id}",
                        strength=EvidenceStrength.DIRECT_OBSERVATION,
                        confidence=0.95,
                        invalidation_conditions="Endpoint changes",
                        evidence_hashes=[res.evidence_hash],
                    ),
                    parent_node_ids=[ctx.intent_id],
                    anchor_asset_ids=[ep.asset_id],
                )
                fact_ids.append(fact.node_id)

        handoff = self.context.build_handoff_summary(
            intent_id=ctx.intent_id,
            worker_id=ctx.worker_id,
            completed_steps=completed_steps,
            open_leads=open_leads,
            fact_ids=fact_ids,
        )
        return HarnessResult(
            harness_name=self.name,
            intent_id=ctx.intent_id,
            worker_id=ctx.worker_id,
            fact_ids=fact_ids,
            finding_ids=finding_ids,
            completed_steps=completed_steps,
            open_leads=open_leads,
            handoff_summary=handoff,
            duration_ms=max(1, int((time.monotonic() - t0) * 1000)),
            tool_errors=tool_errors,
        )

    def _apply_structured_plan(
        self,
        ctx: HarnessContext,
        plan: dict[str, Any],
        step_offset: int = 0,
    ) -> dict[str, Any]:
        """Execute structured actions/observations/candidate_findings strictly through ToolBroker."""
        fact_ids: list[str] = []
        finding_ids: list[str] = []
        completed_steps: list[str] = []
        action_summaries: list[dict[str, Any]] = []
        tool_errors = 0
        collected_hashes: list[str] = []

        for idx, act in enumerate(plan.get("actions", [])):
            if not isinstance(act, dict):
                continue
            tool_name = str(act.get("tool_name", "http_probe"))
            target = str(act.get("target", ""))
            port = act.get("port")
            if self.agent_config is not None:
                allowed_by_agent, deny_reason = self.agent_config.is_tool_allowed(
                    "worker", tool_name
                )
                if not allowed_by_agent:
                    completed_steps.append(f"{tool_name} {target} -> blocked_by_agent_policy")
                    action_summaries.append(
                        {
                            "tool_name": tool_name,
                            "target": target,
                            "status": "blocked_by_agent_policy",
                            "stdout_preview": "",
                            "reason": deny_reason,
                        }
                    )
                    self.store.record_audit(
                        task_id=ctx.task_id,
                        actor="native_harness",
                        event_type="action_blocked_agent_tool_policy",
                        payload={
                            "tool_name": tool_name,
                            "target": target,
                            "worker_agent_tools": self.agent_config.tools("worker"),
                            "reason": deny_reason,
                        },
                    )
                    continue
            res = self.broker.submit(
                ActionProposal(
                    task_id=ctx.task_id,
                    intent_id=ctx.intent_id,
                    worker_id=ctx.worker_id,
                    tool_name=tool_name,
                    target=target,
                    port=int(port) if port is not None else None,
                    params=dict(act.get("params", {})),
                    rationale=str(act.get("rationale", "Harness proposed action")),
                    estimated_impact=str(act.get("estimated_impact", "low")),
                    idempotency_key=f"{ctx.intent_id}:{self.name}:{step_offset + idx}:{tool_name}:{target}",
                    is_idempotent=bool(act.get("is_idempotent", True)),
                    scope_policy=ctx.scope_policy,
                )
            )
            completed_steps.append(f"{tool_name} {target} -> {res.status.value}")
            action_summaries.append(
                {
                    "tool_name": tool_name,
                    "target": target,
                    "status": res.status.value,
                    "stdout_preview": res.stdout[:300],
                    "reason": res.reason,
                }
            )
            if res.status == ActionStatus.FAILED:
                tool_errors += 1
            if res.evidence_hash:
                collected_hashes.append(res.evidence_hash)
                fact_tags_step = ["harness_action_completed"]
                if res.status == ActionStatus.SUCCEEDED and tool_name != "sandbox_write_script":
                    flag_re_step = compile_flag_regex(ctx.scope_policy.flag_regex)
                    m_step_flag = flag_re_step.search(res.stdout or "")
                    if m_step_flag:
                        found_flag = m_step_flag.group(0)
                        fact_tags_step.append("flag_captured")
                        auto_f = self.exploration_graph.add_node(
                            task_id=ctx.task_id,
                            node_type=ExplorationNodeType.FINDING,
                            title=f"Flag captured via {tool_name} ({target})",
                            summary=f"{tool_name} on {target} output matched flag '{found_flag}'.",
                            created_by=ctx.worker_id,
                            status=NodeStatus.CANDIDATE,
                            payload={
                                "intent_id": ctx.intent_id,
                                "captured_flag": found_flag,
                                "expected_substring": found_flag,
                                "verification_probe": {
                                    "tool_name": tool_name,
                                    "target": target,
                                    "port": int(port) if port is not None else None,
                                    "params": dict(act.get("params", {})),
                                    "expected_substring": found_flag,
                                },
                            },
                            evidence=EvidenceMeta(
                                source=f"harness:{self.name}:{tool_name}:{res.action_id}",
                                strength=EvidenceStrength.DIRECT_OBSERVATION,
                                confidence=0.95,
                                invalidation_conditions="Target state changes",
                                evidence_hashes=[res.evidence_hash],
                            ),
                            parent_node_ids=[ctx.intent_id],
                        )
                        finding_ids.append(auto_f.node_id)
                fact = self.exploration_graph.add_node(
                    task_id=ctx.task_id,
                    node_type=ExplorationNodeType.FACT,
                    title=f"{tool_name} on {target} ({res.status.value})",
                    summary=(res.stdout[:200] or res.reason),
                    created_by=ctx.worker_id,
                    status=NodeStatus.COMPLETED,
                    payload={"fact_tags": fact_tags_step, "action_id": res.action_id},
                    evidence=EvidenceMeta(
                        source=f"harness:{self.name}:{tool_name}:{res.action_id}",
                        strength=EvidenceStrength.DIRECT_OBSERVATION,
                        confidence=0.9,
                        invalidation_conditions="Target state changes",
                        evidence_hashes=[res.evidence_hash],
                    ),
                    parent_node_ids=[ctx.intent_id],
                )
                fact_ids.append(fact.node_id)

        for obs in plan.get("observations", []):
            if not isinstance(obs, dict) or not obs.get("value"):
                continue
            try:
                atype = AssetType(str(obs.get("asset_type", "endpoint")))
            except ValueError:
                atype = AssetType.ENDPOINT
            self.asset_graph.ingest_observation(
                AssetObservation(
                    asset_type=atype,
                    value=str(obs["value"]),
                    origin=AssetOrigin.INTERNAL_DISCOVERY,
                    attributes=dict(obs.get("attributes", {})),
                    source_ref=f"harness:{self.name}:{ctx.intent_id}",
                ),
                task_id=ctx.task_id,
            )

        for cand in plan.get("candidate_findings", []):
            if not isinstance(cand, dict) or not cand.get("title"):
                continue
            exp_sub_c = str(cand.get("expected_substring", ""))
            cap_flag_c = str(cand.get("captured_flag", ""))
            if not cap_flag_c and exp_sub_c:
                m_cf = compile_flag_regex(ctx.scope_policy.flag_regex).search(exp_sub_c)
                if m_cf:
                    cap_flag_c = m_cf.group(0)
            finding = self.exploration_graph.add_node(
                task_id=ctx.task_id,
                node_type=ExplorationNodeType.FINDING,
                title=str(cand["title"]),
                summary=str(cand.get("summary", cand["title"])),
                created_by=ctx.worker_id,
                status=NodeStatus.CANDIDATE,
                payload={
                    "intent_id": ctx.intent_id,
                    "captured_flag": cap_flag_c,
                    "expected_substring": exp_sub_c,
                    "verification_probe": cand.get("verification_probe"),
                },
                evidence=EvidenceMeta(
                    source=f"harness:{self.name}",
                    strength=(
                        EvidenceStrength.DIRECT_OBSERVATION
                        if collected_hashes
                        else EvidenceStrength.MODEL_INFERENCE
                    ),
                    confidence=0.85 if collected_hashes else 0.5,
                    invalidation_conditions="Target patched or reconfigured",
                    evidence_hashes=list(collected_hashes),
                ),
                parent_node_ids=[ctx.intent_id],
            )
            finding_ids.append(finding.node_id)

        return {
            "fact_ids": fact_ids,
            "finding_ids": finding_ids,
            "completed_steps": completed_steps,
            "open_leads": [str(x) for x in plan.get("open_leads", [])],
            "action_summaries": action_summaries,
            "tool_errors": tool_errors,
        }


def _safe_json(text: str) -> dict[str, Any]:
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _looks_like_ip(val: str) -> bool:
    try:
        ipaddress.ip_address(val)
        return True
    except ValueError:
        return False
